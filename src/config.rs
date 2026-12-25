use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;

pub const PARAM_TAG: &str = "fw_mg.params.v1";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FirmwareFormat {
    #[default]
    Auto,
    Bin,
    Hex,
    Elf,
}

impl fmt::Display for FirmwareFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Auto => "自动识别",
            Self::Bin => "BIN",
            Self::Hex => "HEX",
            Self::Elf => "ELF",
        };
        f.write_str(s)
    }
}

impl FirmwareFormat {
    pub const ALL: [Self; 4] = [Self::Auto, Self::Bin, Self::Hex, Self::Elf];

    /// 根据扩展名或文件头魔数推断固件格式
    pub fn detect(path: &Path, data: &[u8]) -> Self {
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "bin" => return Self::Bin,
                "hex" | "ihex" => return Self::Hex,
                "elf" | "axf" | "out" | "exe" => return Self::Elf,
                _ => {}
            }
        }
        if data.starts_with(b"\x7fELF") {
            return Self::Elf;
        }
        if data.first() == Some(&b':') {
            return Self::Hex;
        }
        Self::Bin
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProtocolKind {
    #[default]
    Default,
    Swd,
    Jtag,
}

impl fmt::Display for ProtocolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Default => "默认",
            Self::Swd => "SWD",
            Self::Jtag => "JTAG",
        };
        f.write_str(s)
    }
}

impl ProtocolKind {
    pub const ALL: [Self; 3] = [Self::Default, Self::Swd, Self::Jtag];
}

/// 烧写参数：同时写入独立的参数文件与加密的 fwpkg 包
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashParams {
    /// 目标芯片名（probe-rs 内置名称，如 STM32F103C8；留空则自动探测）
    pub chip: String,
    /// SWD 时钟 kHz（0 表示使用调试器默认速率）
    pub speed_khz: u32,
    pub protocol: ProtocolKind,
    pub format: FirmwareFormat,
    /// BIN 固件的烧写起始地址
    pub base_address: u64,
    /// BIN 固件头部跳过的字节数
    pub skip_bytes: u32,
    pub verify: bool,
    pub do_chip_erase: bool,
    pub skip_erase: bool,
    pub keep_unwritten_bytes: bool,
    pub preverify: bool,
    pub attach_under_reset: bool,
    pub allow_erase_all: bool,
    pub reset_after_flash: bool,
    pub note: String,
}

impl Default for FlashParams {
    fn default() -> Self {
        Self {
            chip: String::new(),
            speed_khz: 0,
            protocol: ProtocolKind::Default,
            format: FirmwareFormat::Auto,
            base_address: 0x0800_0000,
            skip_bytes: 0,
            verify: true,
            do_chip_erase: false,
            skip_erase: false,
            keep_unwritten_bytes: false,
            preverify: false,
            attach_under_reset: false,
            allow_erase_all: false,
            reset_after_flash: true,
            note: String::new(),
        }
    }
}

/// 参数文件内容：独立导出或嵌入 fwpkg
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParameterFile {
    pub tag: String,
    pub created_by: String,
    pub firmware_name: String,
    pub firmware_size: u64,
    pub firmware_sha256: String,
    pub params: FlashParams,
}

impl ParameterFile {
    pub fn new(firmware_name: impl Into<String>, firmware: &[u8], params: FlashParams) -> Self {
        let digest = Sha256::digest(firmware);
        Self {
            tag: PARAM_TAG.to_string(),
            created_by: format!("fw_mg {}", APP_VERSION),
            firmware_name: firmware_name.into(),
            firmware_size: firmware.len() as u64,
            firmware_sha256: hex::encode(digest),
            params,
        }
    }

    pub fn to_json_pretty(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec_pretty(self)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let file: Self = serde_json::from_slice(bytes)?;
        if file.tag != PARAM_TAG {
            return Err(serde::de::Error::custom("参数文件标记不匹配"));
        }
        Ok(file)
    }
}

pub fn parse_hex_u64(input: &str) -> Option<u64> {
    let s = input.trim().trim_start_matches("0x").trim_start_matches("0X");
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 16).ok()
}
