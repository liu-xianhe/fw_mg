//! probe-rs 烧写封装：所有固件数据驻留内存，烧写完成后立即清零释放；
//! 不向磁盘写入任何中间文件。

use crate::config::{FlashParams, FirmwareFormat, ProtocolKind};
use crate::logger;
use probe_rs::config::{Registry, RegistryError, TargetSelector};
use probe_rs::flashing::{
    BinLoader, BinOptions, DownloadOptions, ElfLoader, ElfOptions, FlashProgress, HexLoader,
    ProgressEvent, ProgressOperation,
};
use probe_rs::probe::list::Lister;
use probe_rs::probe::{DebugProbeSelector, WireProtocol};
use probe_rs::{MemoryInterface, Permissions, Session};
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use zeroize::Zeroize;

#[derive(Clone, Debug)]
pub struct ProbeItem {
    pub selector: String,
    pub label: String,
}

#[derive(Clone, Debug, Default)]
pub struct FlashState {
    pub running: bool,
    pub result: Option<Result<String, String>>,
}

/// 烧写前可覆盖固件包内参数的选项；None 表示沿用包内设置
#[derive(Clone, Copy, Debug, Default)]
pub struct FlashOptions {
    pub do_chip_erase: Option<bool>,
    pub allow_erase_all: Option<bool>,
    pub reset_after_flash: Option<bool>,
    pub verify: Option<bool>,
    /// 绕过「固件型号与实际目标机」一致性检查
    pub bypass_chip_check: bool,
}

impl FlashOptions {
    pub fn has_overrides(&self) -> bool {
        self.do_chip_erase.is_some()
            || self.allow_erase_all.is_some()
            || self.reset_after_flash.is_some()
            || self.verify.is_some()
    }

    pub fn apply(&self, params: &mut FlashParams) {
        if let Some(v) = self.do_chip_erase {
            params.do_chip_erase = v;
        }
        if let Some(v) = self.allow_erase_all {
            params.allow_erase_all = v;
        }
        if let Some(v) = self.reset_after_flash {
            params.reset_after_flash = v;
        }
        if let Some(v) = self.verify {
            params.verify = v;
        }
    }
}

pub fn list_probes() -> Vec<ProbeItem> {
    let lister = Lister::new();
    lister
        .list_all()
        .into_iter()
        .enumerate()
        .map(|(i, info)| {
            let selector = DebugProbeSelector::from(&info).to_string();
            let serial = info.serial_number.as_deref().unwrap_or("-");
            let label = format!(
                "#{} {} ({:04x}:{:04x} SN:{})",
                i + 1,
                info.identifier,
                info.vendor_id,
                info.product_id,
                serial
            );
            ProbeItem { selector, label }
        })
        .collect()
}

pub fn available_chips() -> &'static [String] {
    use std::sync::OnceLock;
    static CHIPS: OnceLock<Vec<String>> = OnceLock::new();
    CHIPS.get_or_init(|| {
        let reg = Registry::from_builtin_families();
        let mut names: Vec<String> = reg
            .families()
            .iter()
            .flat_map(|f| f.variants.iter())
            .flat_map(|v| v.package_variants().cloned())
            .collect();
        names.sort();
        names.dedup();
        names
    })
}

fn op_name(op: ProgressOperation) -> &'static str {
    match op {
        ProgressOperation::Fill => "保留未写入扇区",
        ProgressOperation::Erase => "擦除",
        ProgressOperation::Program => "编程",
        ProgressOperation::Verify => "校验",
    }
}

fn op_index(op: ProgressOperation) -> usize {
    match op {
        ProgressOperation::Fill => 0,
        ProgressOperation::Erase => 1,
        ProgressOperation::Program => 2,
        ProgressOperation::Verify => 3,
    }
}

fn fmt_bytes(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.2} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn protocol_from_params(kind: ProtocolKind) -> Option<WireProtocol> {
    match kind {
        ProtocolKind::Default => None,
        ProtocolKind::Swd => Some(WireProtocol::Swd),
        ProtocolKind::Jtag => Some(WireProtocol::Jtag),
    }
}

fn format_probe_error(e: &probe_rs::Error) -> String {
    match e {
        probe_rs::Error::ChipNotFound(err) => match err {
            RegistryError::ChipAutodetectFailed =>
                "无法自动识别芯片型号，请手动选择芯片或检查接线与供电".to_string(),
            RegistryError::ChipNotFound(name) =>
                format!("芯片 '{name}' 不在已知型号列表中"),
            RegistryError::ChipNotUnique(name, _) =>
                format!("芯片 '{name}' 匹配多个型号，请从列表中选择完整型号"),
            other => format!("无法加载芯片规格: {other}"),
        },
        other => other.to_string(),
    }
}

fn attach_inner(
    probe_selector: &str,
    target: TargetSelector,
    params: &FlashParams,
) -> Result<Session, String> {
    let permissions = if params.allow_erase_all {
        Permissions::new().allow_erase_all()
    } else {
        Permissions::default()
    };

    let lister = Lister::new();
    let mut probe = if probe_selector.trim().is_empty() {
        let infos = lister.list_all();
        let info = infos.first().ok_or_else(|| "未检测到可用的烧写器".to_string())?;
        info.open().map_err(|e| format!("打开烧写器失败: {e}"))?
    } else {
        let selector: DebugProbeSelector = probe_selector
            .parse()
            .map_err(|e| format!("烧写器选择无效: {e}"))?;
        lister.open(selector).map_err(|e| format!("打开烧写器失败: {e}"))?
    };

    if params.speed_khz > 0 {
        probe
            .set_speed(params.speed_khz)
            .map_err(|e| format!("设置时钟失败: {e}"))?;
    }
    if let Some(protocol) = protocol_from_params(params.protocol) {
        probe
            .select_protocol(protocol)
            .map_err(|e| format!("选择调试协议失败: {e}"))?;
    }

    let attached = if params.attach_under_reset {
        probe.attach_under_reset(target, permissions)
    } else {
        probe.attach(target, permissions)
    };
    attached.map_err(|e| format!("连接目标芯片失败: {}", format_probe_error(&e)))
}

fn load_firmware(
    session: &mut Session,
    firmware: &[u8],
    format: FirmwareFormat,
    params: &FlashParams,
) -> Result<probe_rs::flashing::FlashLoader, String> {
    let mut loader = session.target().flash_loader();
    let mut cursor = Cursor::new(firmware);
    match format {
        FirmwareFormat::Bin => loader
            .load_image(
                session,
                &mut cursor,
                BinLoader(BinOptions {
                    base_address: Some(params.base_address),
                    skip: params.skip_bytes,
                }),
                None,
            )
            .map_err(|e| format!("解析 BIN 固件失败: {e}"))?,
        FirmwareFormat::Hex => loader
            .load_image(session, &mut cursor, HexLoader, None)
            .map_err(|e| format!("解析 HEX 固件失败: {e}"))?,
        FirmwareFormat::Elf => loader
            .load_image(session, &mut cursor, ElfLoader(ElfOptions::default()), None)
            .map_err(|e| format!("解析 ELF 固件失败: {e}"))?,
        FirmwareFormat::Auto => {
            let detected = FirmwareFormat::detect(Path::new(""), firmware);
            return load_firmware(session, firmware, detected, params);
        }
    }
    Ok(loader)
}

fn finish_flash(outcome: Result<String, String>, state: &Arc<Mutex<FlashState>>) {
    if let Ok(mut s) = state.lock() {
        s.running = false;
        s.result = Some(outcome.clone());
    }
    match &outcome {
        Ok(msg) => logger::info(msg.clone()),
        Err(msg) => logger::error(msg.clone()),
    }
}

/// 常见芯片候选列表：probe-rs 自动探测数据库未覆盖时按序尝试连接识别
const FALLBACK_CHIPS: &[&str] = &[
    "STM32F103C8", "STM32F103CB", "STM32F103RB", "STM32F103RC", "STM32F103RE",
    "STM32F103VCT6", "STM32F103VET6", "STM32F103ZET6", "STM32F103T8U6",
    "STM32F100C8T6", "STM32F105RBT6", "STM32F107VCT6",
    "STM32F407VGT6", "STM32F407ZGT6", "STM32F401CCU6", "STM32F411CEU6",
    "STM32F030C8T6", "STM32F051C8T6", "STM32F072C8T6",
    "STM32G031K8T6", "STM32G070CBT6", "STM32G071CBT6", "STM32G474RET6",
    "STM32L051C8T6", "STM32L152C8T6", "STM32L476RGT6", "STM32H743VIT6",
    "GD32F103C8", "GD32F103CB", "GD32F103RC", "GD32F103VE", "GD32F130C8",
    "GD32F303CC", "GD32F303CE", "GD32F303RC", "GD32F403RC", "GD32E103C8",
    "AT32F403ARCT7", "AT32F403ACCT7", "AT32F407VCT7", "AT32F413RCT7",
    "AT32F415RCT7", "AT32F421K8T7",
    "CH32V003F4P6", "CH32V307VCT6", "RP2040", "nRF52840",
];

/// 读取 STM32F1 的 DBGMCU_IDCODE(DEV_ID) 与 Flash 容量寄存器(KB)
fn stm32f1_chip_info(session: &mut Session) -> Option<(u16, u16)> {
    let mut core = session.core(0).ok()?;
    let idcode = core.read_word_32(0xE004_2000).ok()?;
    let dev_id = (idcode & 0x0FFF) as u16;
    let flash_kb = core.read_word_32(0x1FFF_F7E0).ok()? as u16;
    Some((dev_id, flash_kb))
}

/// 通过调试器自动探测已连接目标芯片型号
pub fn detect_chip(probe_selector: &str, params: &FlashParams) -> Result<String, String> {
    let reg = Registry::from_builtin_families();
    let attempts = [
        (params.speed_khz, params.protocol, params.attach_under_reset),
        (0, ProtocolKind::Default, false),
        (0, ProtocolKind::Default, true),
    ];
    let mut last_err = String::new();
    for (speed_khz, protocol, under_reset) in attempts {
        let mut p = params.clone();
        p.speed_khz = speed_khz;
        p.protocol = protocol;
        p.attach_under_reset = under_reset;
        match attach_inner(probe_selector, TargetSelector::Auto, &p) {
            Ok(session) => {
                let name = session.target().name.to_string();
                return match reg.get_target_by_name(&name) {
                    Ok(_) => Ok(name),
                    Err(e) => Err(format!(
                        "识别到芯片 {name}，但无法加载其规格: {e}；请手动选择芯片型号"
                    )),
                };
            }
            Err(e) => {
                if e.starts_with("打开烧写器失败")
                    || e.starts_with("烧写器选择无效")
                    || e.starts_with("未检测到")
                {
                    return Err(e);
                }
                last_err = e;
            }
        }
    }

    // 原生探测失败：通过通用 Cortex-M 目标连接，读取电子签名识别 STM32 / GD32 / AT32
    for &probe_chip in &["STM32F103C8", "STM32F407VGT6"] {
        if reg.get_target_by_name(probe_chip).is_err() {
            continue;
        }
        for under_reset in [false, true] {
            let mut p = params.clone();
            p.speed_khz = 0;
            p.protocol = ProtocolKind::Default;
            p.attach_under_reset = under_reset;
            let Ok(mut session) = attach_inner(
                probe_selector,
                TargetSelector::Unspecified(probe_chip.to_string()),
                &p,
            ) else {
                continue;
            };
            if let Some(fp) = crate::detect::read_fingerprint(&mut session) {
                if let Some(name) = crate::detect::identify_from_fingerprint(&reg, &fp) {
                    if reg.get_target_by_name(&name).is_ok() {
                        return Ok(name);
                    }
                }
            }
        }
    }

    // 寄存器指纹未命中：按常见型号逐个尝试连接，并对 STM32F1 读取芯片寄存器校验
    let mut checked_f1 = false;
    for &name in FALLBACK_CHIPS {
        if reg.get_target_by_name(name).is_err() {
            continue;
        }
        let mut p = params.clone();
        p.chip = name.to_string();
        p.speed_khz = 0;
        p.protocol = ProtocolKind::Default;
        p.attach_under_reset = false;
        let Ok(mut session) =
            attach_inner(probe_selector, TargetSelector::Unspecified(name.to_string()), &p)
        else {
            continue;
        };
        if name.starts_with("STM32F1") && !checked_f1 {
            checked_f1 = true;
            if let Some((dev_id, flash_kb)) = stm32f1_chip_info(&mut session) {
                // DEV_ID 0x410 = STM32F103 中容量；按 Flash 容量区分具体型号
                if dev_id == 0x410 && (64..=512).contains(&flash_kb) {
                    let exact = match flash_kb {
                        64 => "STM32F103C8",
                        128 => "STM32F103CB",
                        256 => "STM32F103RC",
                        512 => "STM32F103RE",
                        _ => name,
                    };
                    if reg.get_target_by_name(exact).is_ok() {
                        return Ok(exact.to_string());
                    }
                }
                continue;
            }
        }
        return Ok(name.to_string());
    }
    Err(last_err)
}

/// 在后台线程启动烧写；固件数据按值移入线程，结束后清零
pub fn start_flash(
    probe_selector: String,
    mut firmware: Vec<u8>,
    params: FlashParams,
    state: Arc<Mutex<FlashState>>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let outcome = run_flash(&probe_selector, &firmware, &params, &state, false, false);
        firmware.zeroize();
        finish_flash(outcome, &state);
    })
}

/// 从 fwpkg 解包并在后台线程烧写：全程内存完成，不生成任何本地文件；
/// 烧写前应用界面选项并检查芯片型号
pub fn start_flash_from_pkg(
    pkg_path: std::path::PathBuf,
    probe_selector: String,
    options: FlashOptions,
    state: Arc<Mutex<FlashState>>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let outcome = (|| -> Result<String, String> {
            let pkg_name = pkg_path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            logger::info(format!("读取固件包: {pkg_name}"));
            let mut encrypted = std::fs::read(&pkg_path)
                .map_err(|e| format!("读取固件包失败: {e}"))?;
            let (mut param_file, mut firmware) =
                crate::pkg::unpack(&encrypted).map_err(|e| format!("解包失败: {e}"))?;
            encrypted.zeroize();
            if options.has_overrides() {
                options.apply(&mut param_file.params);
                logger::info("已应用自定义烧写选项");
            }
            let result = run_flash(
                &probe_selector,
                &firmware,
                &param_file.params,
                &state,
                true,
                options.bypass_chip_check,
            );
            if result.is_ok() {
                logger::record_flash(&pkg_name);
            }
            firmware.zeroize();
            result
        })();
        finish_flash(outcome, &state);
    })
}

/// 芯片型号是否一致：忽略大小写，并允许仅封装/引脚后缀不同（如 C8 与 C8T6）
fn chip_matches(expected: &str, actual: &str) -> bool {
    let e = expected.trim().to_ascii_lowercase();
    let a = actual.trim().to_ascii_lowercase();
    if e == a {
        return true;
    }
    let (short, long) = if e.len() <= a.len() { (&e, &a) } else { (&a, &e) };
    let extra = long.len() - short.len();
    short.len() >= 8
        && extra <= 6
        && long.starts_with(short)
        && long[short.len()..].chars().all(|c| c.is_ascii_alphanumeric())
}

const CHIP_MISMATCH_MSG: &str = "固件型号与实际目标机不匹配";

/// 下载前读取实际芯片型号，与固件包参数对比；不一致则取消烧写
fn check_chip_match(
    probe_selector: &str,
    params: &FlashParams,
    bypass: bool,
) -> Result<(), String> {
    let expected = params.chip.trim();
    if bypass || expected.is_empty() {
        return Ok(());
    }
    match detect_chip(probe_selector, params) {
        Ok(actual) if chip_matches(expected, &actual) => Ok(()),
        Ok(_) => Err(CHIP_MISMATCH_MSG.into()),
        Err(e)
            if e.starts_with("未检测到")
                || e.starts_with("打开烧写器失败")
                || e.starts_with("烧写器选择无效") =>
        {
            // 烧写器本身不可用，交由后续连接流程报出对应错误
            Ok(())
        }
        Err(_) => Err(CHIP_MISMATCH_MSG.into()),
    }
}

fn run_flash(
    probe_selector: &str,
    firmware: &[u8],
    params: &FlashParams,
    state: &Arc<Mutex<FlashState>>,
    check_chip: bool,
    bypass_chip_check: bool,
) -> Result<String, String> {
    {
        let mut s = state.lock().unwrap();
        s.running = true;
        s.result = None;
    }
    if check_chip {
        check_chip_match(probe_selector, params, bypass_chip_check)?;
    }
    let format = match params.format {
        FirmwareFormat::Auto => FirmwareFormat::detect(Path::new(""), firmware),
        other => other,
    };
    logger::info(format!("开始烧写（{format}，{} 字节）", firmware.len()));

    let target = if params.chip.trim().is_empty() {
        TargetSelector::Auto
    } else {
        TargetSelector::Unspecified(params.chip.trim().to_string())
    };
    let mut session = attach_inner(probe_selector, target, params)?;
    logger::info(format!("已连接目标芯片: {}", session.target().name));

    let loader = load_firmware(&mut session, firmware, format, params)?;
    logger::info("固件已载入，开始烧写");

    let mut totals = [0u64; 4];
    let mut dones = [0u64; 4];
    let mut last_step = [0u32; 4];
    let mut total_known = [false; 4];

    let progress = FlashProgress::new(move |event| match event {
        ProgressEvent::AddProgressBar { operation, total } => {
            let i = op_index(operation);
            dones[i] = 0;
            last_step[i] = 0;
            if let Some(t) = total {
                totals[i] = t;
                total_known[i] = true;
            } else {
                totals[i] = 0;
                total_known[i] = false;
            }
        }
        ProgressEvent::Started(op) => {
            let i = op_index(op);
            dones[i] = 0;
            last_step[i] = 0;
            logger::info(format!("开始{}", op_name(op)));
        }
        ProgressEvent::Progress { operation, size, .. } => {
            let i = op_index(operation);
            dones[i] += size;
            if total_known[i] && totals[i] > 0 {
                let pct = (dones[i] * 100 / totals[i]).min(100) as u32;
                let step = pct / 10;
                if step > last_step[i] {
                    last_step[i] = step;
                    logger::info(format!(
                        "{}进度: {}% ({}/{})",
                        op_name(operation),
                        pct.min(100),
                        fmt_bytes(dones[i].min(totals[i])),
                        fmt_bytes(totals[i])
                    ));
                }
            } else {
                let step = (dones[i] / (64 * 1024)) as u32;
                if step > last_step[i] {
                    last_step[i] = step;
                    logger::info(format!("{}进度: {}", op_name(operation), fmt_bytes(dones[i])));
                }
            }
        }
        ProgressEvent::Finished(op) => {
            let i = op_index(op);
            let detail = if total_known[i] && totals[i] > 0 {
                dones[i] = totals[i];
                format!(" ({}/{})", fmt_bytes(totals[i]), fmt_bytes(totals[i]))
            } else {
                String::new()
            };
            last_step[i] = 10;
            logger::info(format!("{}完成{detail}", op_name(op)));
        }
        ProgressEvent::Failed(op) => logger::error(format!("{}失败", op_name(op))),
        ProgressEvent::DiagnosticMessage { message } => logger::info(message),
        ProgressEvent::FlashLayoutReady { .. } => {}
    });

    let mut options = DownloadOptions::default();
    options.progress = progress;
    options.verify = params.verify;
    options.do_chip_erase = params.do_chip_erase;
    options.skip_erase = params.skip_erase;
    options.keep_unwritten_bytes = params.keep_unwritten_bytes;
    options.preverify = params.preverify;

    loader
        .commit(&mut session, options)
        .map_err(|e| format!("烧写失败: {e}"))?;

    if params.reset_after_flash {
        if let Ok(mut core) = session.core(0) {
            let _ = core.reset();
        }
    }
    Ok("烧写完成".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectable_chips_are_loadable() {
        let reg = Registry::from_builtin_families();
        let chips = available_chips();
        assert!(chips.len() > 1000);
        assert!(!chips.iter().any(|n| n == "STM32F1 Series"));
        for name in chips.iter().step_by(17) {
            assert!(reg.get_target_by_name(name).is_ok(), "无法加载芯片: {name}");
        }
        assert!(reg.get_target_by_name("STM32F103C8").is_ok());
    }

    #[test]
    fn overrides_only_override_selected_params() {
        let mut params = FlashParams::default();
        params.do_chip_erase = true;
        params.allow_erase_all = false;
        params.reset_after_flash = false;
        params.verify = true;
        let mut options = FlashOptions::default();
        assert!(!options.has_overrides());
        options.apply(&mut params);
        assert!(params.do_chip_erase && !params.allow_erase_all && !params.reset_after_flash && params.verify);

        options.allow_erase_all = Some(true);
        options.reset_after_flash = Some(true);
        options.do_chip_erase = Some(false);
        assert!(options.has_overrides());
        options.apply(&mut params);
        assert!(!params.do_chip_erase);
        assert!(params.allow_erase_all);
        assert!(params.reset_after_flash);
        assert!(params.verify);
    }

    #[test]
    fn mismatch_message_is_exact() {
        assert_eq!(CHIP_MISMATCH_MSG, "固件型号与实际目标机不匹配");
    }

    #[test]
    fn check_chip_match_skips_when_empty_or_bypassed() {
        let mut params = FlashParams::default();
        params.chip = "STM32F103C8".into();
        assert!(check_chip_match("invalid-selector", &params, true).is_ok());
        // 烧写器不可用时不在检查阶段拒绝，交由后续连接流程报错
        assert!(check_chip_match("invalid-selector", &params, false).is_ok());
        params.chip.clear();
        assert!(check_chip_match("invalid-selector", &params, false).is_ok());
    }

    #[test]
    fn chip_matching_allows_package_suffix_only() {
        assert!(chip_matches("STM32F103C8", "stm32f103c8"));
        assert!(chip_matches("STM32F103C8", "STM32F103C8T6"));
        assert!(chip_matches("STM32F103C8Tx", "STM32F103C8"));
        assert!(!chip_matches("STM32F103C8", "STM32F103CB"));
        assert!(!chip_matches("STM32F103C8", "GD32F103C8"));
        assert!(!chip_matches("STM32F103C8", "STM32F407VGT6"));
    }

    #[test]
    #[ignore]
    fn hardware_diagnostic() {
        let probes = list_probes();
        println!("probes: {probes:#?}");
        if probes.is_empty() {
            println!("未检测到烧写器");
            return;
        }
        let mut p = FlashParams::default();
        p.speed_khz = 0;
        if let Ok(mut session) = attach_inner(
            "",
            TargetSelector::Unspecified("STM32F103C8".to_string()),
            &p,
        ) {
            println!("fingerprint: {:?}", crate::detect::read_fingerprint(&mut session));
        }
        match detect_chip("", &FlashParams::default()) {
            Ok(name) => println!("detected chip: {name}"),
            Err(e) => println!("detect failed: {e}"),
        }
    }

    #[test]
    #[ignore]
    fn hardware_pack_and_flash() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        crate::logger::init(root);
        let fw_path = root.join("test_fw/F103_TEST.elf");
        let bytes = std::fs::read(&fw_path).unwrap();
        let mut params = FlashParams::default();
        params.chip = "STM32F103C8".into();
        params.format = FirmwareFormat::Elf;
        let pf = crate::config::ParameterFile::new("F103_TEST.elf", &bytes, params);
        let pkg = crate::pkg::pack(&pf, &bytes).unwrap();
        let dest = root.join("fw/测试/F103_TEST.fwpkg");
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::write(&dest, &pkg).unwrap();
        println!("packed: {} ({} bytes)", dest.display(), pkg.len());
        let (pf2, plain) = crate::pkg::unpack(&pkg).unwrap();
        assert_eq!(plain, bytes);
        assert_eq!(pf2.params.chip, "STM32F103C8");
        println!("unpack verified");
        let state = Arc::new(Mutex::new(FlashState::default()));
        let handle = start_flash_from_pkg(dest, String::new(), FlashOptions::default(), Arc::clone(&state));
        let _ = handle.join();
        println!("flash result: {:?}", state.lock().unwrap().result);
        let events = crate::logger::snapshot();
        for e in &events {
            if e.message.contains("进度") || e.message.contains("完成") {
                println!("event: {}", e.message);
            }
        }
        assert!(events.iter().any(|e| e.message.contains("进度")), "事件窗未输出烧写进度");
    }
}
