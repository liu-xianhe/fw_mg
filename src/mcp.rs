//! MCP（Model Context Protocol）接口：基于官方 Rust SDK `rmcp`，以 `fw_mg mcp` 启动，
//! 通过 stdio 传输的 JSON-RPC 2.0 消息供 AI 客户端调用。
//!
//! 只开放两个能力：打包（pack_firmware）、烧写（flash_package）。
//! 不提供任何列举、查询事件或扫描工具；返回内容绝不透露固件包内部参数、固件信息或烧写细节。

use crate::config::{FlashParams, FirmwareFormat, ParameterFile};
use crate::firmware::{FwNode, FwNodeKind, scan_fw_dir};
use crate::flash::{self, FlashOptions, FlashState};
use crate::logger;
use crate::paths::AppPaths;
use crate::pkg;
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock},
    tool, tool_handler, tool_router,
    transport::stdio,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const MAX_FIRMWARE_BYTES: usize = 64 * 1024 * 1024;
const FLASH_TIMEOUT_SECS: u64 = 300;
const MAX_CANDIDATES: usize = 8;

type ToolResult = Result<String, CallToolResult>;

fn tool_err(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(msg.into())])
}

#[derive(Deserialize, JsonSchema)]
struct PackArgs {
    /// 本地固件文件路径，由调用方自行提供
    firmware: String,
    /// 目标芯片型号；留空先尝试自动检测，未检测到时返回询问
    #[serde(default)]
    chip: Option<String>,
    /// 输出的固件包文件名，默认使用固件文件名
    #[serde(default)]
    name: Option<String>,
    /// 烧写器选择器，仅用于自动检测芯片；留空自动选择
    #[serde(default)]
    probe: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct FlashArgs {
    /// 固件包名称或相对固件目录的路径
    package: String,
    /// 烧写器选择器，留空自动选择
    #[serde(default)]
    probe: Option<String>,
    /// 是否绕过芯片型号一致性检查
    #[serde(default)]
    bypass_chip_check: Option<bool>,
}

struct FwMcpServer {
    paths: AppPaths,
    tool_router: ToolRouter<Self>,
}

#[tool_router(router = mcp_router)]
impl FwMcpServer {
    #[tool(name = "pack_firmware", description = "将调用方提供的固件文件打包为固件包；自动检测芯片，未检测到或未匹配时返回确认信息；普通模式拒绝打包")]
    async fn pack_firmware(&self, Parameters(args): Parameters<PackArgs>) -> ToolResult {
        if !self.paths.admin_mode {
            return Err(tool_err("当前为普通模式，不允许打包操作"));
        }
        let paths = self.paths.clone();
        tokio::task::spawn_blocking(move || pack_firmware(&paths, &args))
            .await
            .map_err(|_| tool_err("打包失败"))?
    }

    #[tool(name = "flash_package", description = "按固件包名称查找并烧写；未找到时返回相近包名供确认")]
    async fn flash_package(&self, Parameters(args): Parameters<FlashArgs>) -> ToolResult {
        let paths = self.paths.clone();
        tokio::task::spawn_blocking(move || flash_package(&paths, &args))
            .await
            .map_err(|_| tool_err("烧写失败"))?
    }
}

#[tool_handler(router = self.tool_router, name = "fw-mg")]
impl ServerHandler for FwMcpServer {}

impl FwMcpServer {
    fn new(paths: AppPaths) -> Self {
        let tool_router = Self::mcp_router();
        Self { paths, tool_router }
    }
}

pub fn run_stdio() -> i32 {
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("MCP 运行时初始化失败: {e}");
            return 1;
        }
    };
    runtime.block_on(async {
        let paths = AppPaths::detect();
        if !paths.license_ok {
            return 1;
        }
        logger::init(&paths.root);
        let server = FwMcpServer::new(paths);
        let running = match server.serve(stdio()).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("MCP 服务启动失败: {e}");
                return 1;
            }
        };
        if let Err(e) = running.waiting().await {
            eprintln!("MCP 服务退出异常: {e}");
            return 1;
        }
        0
    })
}

// ---------------------------------------------------------------------------
// 相近名称匹配（用于芯片型号与固件包名的确认流程）
// ---------------------------------------------------------------------------

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().take(32).collect();
    let b: Vec<char> = b.chars().take(32).collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn similarity(query: &str, candidate: &str) -> f64 {
    let q = query.to_ascii_lowercase();
    let c = candidate.to_ascii_lowercase();
    if q.is_empty() || c.is_empty() {
        return 0.0;
    }
    if q == c {
        return 1.0;
    }
    let mut score: f64 = 0.0;
    if c.starts_with(&q) {
        score = score.max(0.90 + 10.0 / (c.len() as f64 + 10.0));
    } else if c.contains(&q) || q.contains(&c) {
        score = score.max(0.78);
    }
    let common_prefix = q.chars().zip(c.chars()).take_while(|(x, y)| x == y).count();
    if common_prefix >= 2 {
        score = score.max(common_prefix as f64 / q.len().max(c.len()) as f64 * 0.85);
    }
    let max_len = q.chars().count().max(c.chars().count()).max(1) as f64;
    score = score.max((1.0 - levenshtein(&q, &c) as f64 / max_len) * 0.90);
    score
}

fn close_matches(query: &str, pool: &[String], limit: usize) -> Vec<String> {
    let mut scored: Vec<(f64, &String)> = pool
        .iter()
        .map(|s| (similarity(query, s), s))
        .filter(|(score, _)| *score >= 0.48)
        .collect();
    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(b.1))
    });
    scored.into_iter().take(limit).map(|(_, s)| s.clone()).collect()
}

fn exact_chip<'a>(query: &str, chips: &'a [String]) -> Option<&'a String> {
    let q = query.trim().to_ascii_lowercase();
    chips.iter().find(|c| c.to_ascii_lowercase() == q)
}

// ---------------------------------------------------------------------------
// 打包：仅管理模式；自动检测芯片，否则询问型号或返回相近型号供确认
// ---------------------------------------------------------------------------

fn pack_firmware(paths: &AppPaths, args: &PackArgs) -> ToolResult {
    let fw_path = Path::new(args.firmware.trim());
    let mut bytes = match std::fs::read(fw_path) {
        Ok(b) => b,
        Err(_) => return Err(tool_err("无法读取固件文件，请检查路径")),
    };
    if bytes.is_empty() {
        bytes.zeroize();
        return Err(tool_err("固件文件为空"));
    }
    if bytes.len() > MAX_FIRMWARE_BYTES {
        bytes.zeroize();
        return Err(tool_err("固件文件超过 64MB 限制"));
    }

    let chip = match args.chip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(query) => {
            let chips = flash::available_chips();
            match exact_chip(query, chips) {
                Some(exact) => exact.clone(),
                None => {
                    let candidates = close_matches(query, chips, MAX_CANDIDATES);
                    bytes.zeroize();
                    return Ok(json!({
                        "status": "confirm_chip",
                        "message": "请向用户确认目标芯片型号，并从相近型号中重新调用打包",
                        "candidates": candidates
                    })
                    .to_string());
                }
            }
        }
        None => match flash::detect_chip(args.probe.as_deref().unwrap_or(""), &FlashParams::default()) {
            Ok(name) => name,
            Err(_) => {
                bytes.zeroize();
                return Ok(json!({
                    "status": "need_chip",
                    "message": "未自动检测到目标芯片，请询问用户目标芯片型号后重新调用打包并提供 chip 参数",
                    "candidates": []
                })
                .to_string());
            }
        },
    };

    let stem = fw_path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let raw_name = args.name.as_deref().unwrap_or("").trim();
    let name = if raw_name.is_empty() {
        format!("{stem}.fwpkg")
    } else if raw_name.ends_with(".fwpkg") {
        raw_name.to_string()
    } else {
        format!("{raw_name}.fwpkg")
    };
    if name.is_empty()
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        bytes.zeroize();
        return Err(tool_err("固件包文件名无效"));
    }

    let mut params = FlashParams::default();
    params.chip = chip;
    params.format = FirmwareFormat::detect(fw_path, &bytes);
    let param_file = ParameterFile::new(
        fw_path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
        &bytes,
        params,
    );
    let dest = paths.fw_dir.join(&name);
    let result = pkg::pack(&param_file, &bytes)
        .map_err(|_| "打包失败".to_string())
        .and_then(|pkg_bytes| std::fs::write(&dest, pkg_bytes).map_err(|_| "保存固件包失败".to_string()));
    bytes.zeroize();
    if let Err(e) = result {
        return Err(tool_err(e));
    }
    logger::info(format!("MCP 导出固件包: {name}"));
    Ok(json!({ "status": "ok", "package": name }).to_string())
}

// ---------------------------------------------------------------------------
// 烧写：按包名查找；未命中时只返回相近包名供确认
// ---------------------------------------------------------------------------

fn collect_packages<'a>(node: &'a FwNode, out: &mut Vec<&'a FwNode>) {
    for child in &node.children {
        match child.kind {
            FwNodeKind::Dir => collect_packages(child, out),
            FwNodeKind::Package => out.push(child),
        }
    }
}

fn package_names(nodes: &[&FwNode]) -> Vec<String> {
    nodes.iter().map(|n| n.name.clone()).collect()
}

/// 仅返回固件包名称，不泄露路径、备注或包内参数
fn confirm_package_response(query: &str, pool: &[&FwNode]) -> String {
    let names = package_names(pool);
    let candidates = close_matches(query, &names, MAX_CANDIDATES);
    json!({
        "status": "confirm_package",
        "message": "未找到该固件包，请向用户确认包名后重新调用烧写",
        "candidates": candidates
    })
    .to_string()
}

/// 在 fw 目录内按名称查找唯一固件包；不允许绝对路径或路径穿越
fn find_package(fw_dir: &Path, query: &str) -> Result<Option<PathBuf>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("未指定固件包".into());
    }
    if q.starts_with('/') || q.starts_with('\\') || q.contains("..") || q.contains(':') {
        return Err("固件包名称无效".into());
    }
    let q_norm = q.replace('\\', "/");
    let tree = scan_fw_dir(fw_dir);
    let mut nodes = Vec::new();
    collect_packages(&tree, &mut nodes);
    let with_ext = format!("{q}.fwpkg");
    let mut matched: Vec<PathBuf> = nodes
        .iter()
        .filter(|n| {
            n.name.eq_ignore_ascii_case(q)
                || n.name.eq_ignore_ascii_case(&with_ext)
                || n.rel_path.eq_ignore_ascii_case(&q_norm)
        })
        .map(|n| n.path.clone())
        .collect();
    if matched.len() > 1 {
        matched.sort();
        matched.dedup();
    }
    match matched.len() {
        0 => Ok(None),
        1 => Ok(Some(matched.remove(0))),
        _ => Err("存在多个同名固件包，请提供具体路径".into()),
    }
}

/// 只返回固定的安全提示，绝不回显包内芯片、格式、地址、大小或固件细节
fn safe_flash_error(err: &str) -> String {
    if err.contains("固件型号与实际目标机不匹配") {
        return "固件型号与实际目标机不匹配".into();
    }
    if err.contains("烧写超时") {
        return "烧写超时".into();
    }
    if err.contains("读取固件包失败") {
        return "读取固件包失败".into();
    }
    if err.contains("解包失败") {
        return "固件包无效或已损坏".into();
    }
    if err.contains("未检测到可用的烧写器") {
        return "未检测到可用的烧写器".into();
    }
    if err.contains("烧写器选择无效") {
        return "烧写器选择无效".into();
    }
    if err.contains("打开烧写器失败") || err.contains("设置时钟失败") || err.contains("选择调试协议失败") {
        return "打开烧写器失败".into();
    }
    if err.contains("连接目标芯片失败") {
        return "连接目标芯片失败，请检查接线、供电与芯片型号".into();
    }
    if err.contains("固件失败") {
        return "固件解析失败".into();
    }
    "烧写失败".into()
}

fn flash_package(paths: &AppPaths, args: &FlashArgs) -> ToolResult {
    let tree = scan_fw_dir(&paths.fw_dir);
    let mut nodes = Vec::new();
    collect_packages(&tree, &mut nodes);

    let path = match find_package(&paths.fw_dir, &args.package) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(confirm_package_response(args.package.trim(), &nodes)),
        Err(e) if e == "存在多个同名固件包，请提供具体路径" => {
            return Ok(json!({
                "status": "confirm_package",
                "message": "存在多个同名固件包，请向用户确认具体路径后重新调用烧写",
                "candidates": []
            })
            .to_string());
        }
        Err(_) => return Ok(confirm_package_response(args.package.trim(), &nodes)),
    };

    let pkg_name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    logger::info(format!("MCP 烧写固件包: {pkg_name}"));
    let state = Arc::new(Mutex::new(FlashState::default()));
    let options = FlashOptions {
        bypass_chip_check: args.bypass_chip_check.unwrap_or(false),
        ..Default::default()
    };
    let _ = flash::start_flash_from_pkg(
        path,
        args.probe.clone().unwrap_or_default(),
        options,
        Arc::clone(&state),
    );

    let start = Instant::now();
    let outcome = loop {
        {
            let guard = state.lock().unwrap();
            if let Some(result) = guard.result.clone() {
                break result;
            }
        }
        if start.elapsed() > Duration::from_secs(FLASH_TIMEOUT_SECS) {
            return Err(tool_err("烧写超时"));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    match outcome {
        Ok(_) => Ok(json!({ "status": "ok", "package": pkg_name, "message": "烧写完成" }).to_string()),
        Err(e) => Err(tool_err(safe_flash_error(&e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(admin: bool) -> AppPaths {
        let root = std::env::temp_dir().join(format!("fw_mg_mcp_test_{}", std::process::id()));
        AppPaths { fw_dir: root.join("fw"), root, admin_mode: admin, license_ok: true }
    }

    fn names(admin: bool) -> Vec<String> {
        FwMcpServer::new(paths(admin))
            .tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect()
    }

    #[test]
    fn only_pack_and_flash_are_exposed() {
        for admin in [false, true] {
            let mut list = names(admin);
            list.sort();
            assert_eq!(list, vec!["flash_package", "pack_firmware"]);
        }
    }

    #[test]
    fn tool_definitions_have_input_schemas() {
        let tools = FwMcpServer::new(paths(true)).tool_router.list_all();
        let pack = tools.iter().find(|t| t.name == "pack_firmware").unwrap();
        let pack_schema = serde_json::to_value(pack.input_schema.as_ref()).unwrap();
        assert_eq!(pack_schema["type"], "object");
        assert_eq!(pack_schema["required"], json!(["firmware"]));

        let flash = tools.iter().find(|t| t.name == "flash_package").unwrap();
        let flash_schema = serde_json::to_value(flash.input_schema.as_ref()).unwrap();
        assert_eq!(flash_schema["required"], json!(["package"]));
    }

    #[test]
    fn normal_mode_rejects_pack() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let result = rt.block_on(async {
            FwMcpServer::new(paths(false))
                .pack_firmware(Parameters(PackArgs {
                    firmware: "test.bin".into(),
                    chip: None,
                    name: None,
                    probe: None,
                }))
                .await
        });
        let err = result.unwrap_err();
        assert_eq!(err.is_error, Some(true));
    }

    #[test]
    fn close_matches_suggest_near_names() {
        let pool: Vec<String> = vec!["STM32F103C8".into(), "STM32F103CB".into(), "GD32F103C8".into(), "AT32F403ARCT7".into()];
        let chips = close_matches("STM32F103C8T6", &pool, 8);
        assert_eq!(chips.first().map(String::as_str), Some("STM32F103C8"));
        assert!(chips.contains(&"STM32F103CB".to_string()));
        assert!(!chips.contains(&"AT32F403ARCT7".to_string()));
    }

    #[test]
    fn safe_errors_never_echo_internal_details() {
        let msg = safe_flash_error("连接目标芯片失败: Unable to load specification for chip STM32F103C8 / 0x08000000");
        assert!(!msg.contains("STM32"));
        assert!(!msg.contains("0x08000000"));
        assert!(msg.contains("连接目标芯片失败"));
        assert_eq!(safe_flash_error("解包失败: 参数解析失败: firmware_sha256"), "固件包无效或已损坏");
    }

    #[test]
    fn find_package_stays_inside_fw_dir() {
        let dir = std::env::temp_dir().join(format!("fw_mg_mcp_pkg_{}", std::process::id()));
        let sub = dir.join("v1");
        std::fs::create_dir_all(&sub).unwrap();
        let target = sub.join("demo.fwpkg");
        std::fs::write(&target, b"placeholder").unwrap();
        assert_eq!(find_package(&dir, "demo").unwrap(), Some(target.clone()));
        assert_eq!(find_package(&dir, "demo.fwpkg").unwrap(), Some(target.clone()));
        assert_eq!(find_package(&dir, "v1/demo.fwpkg").unwrap(), Some(target.clone()));
        assert_eq!(find_package(&dir, "missing").unwrap(), None);
        assert!(find_package(&dir, "../outside.fwpkg").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
