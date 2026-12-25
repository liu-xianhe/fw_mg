//! 机器绑定授权：读取当前计算机标识派生密钥，与软件根目录的 license.key 比对。
//! 授权验证与注册机共用本模块，确保同一台机器生成的密钥一致。

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const LICENSE_FILE: &str = "license.key";

#[allow(dead_code)]
const CODE_DOMAIN: &[u8] = b"fw_mg::machine-code::v1";
const KEY_DOMAIN: &[u8] = b"fw_mg::license-key::v1";

#[cfg(windows)]
fn volume_serial() -> Option<u32> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
    }

    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let root = format!("{drive}\\");
    let wide: Vec<u16> = OsStr::new(&root).encode_wide().chain(Some(0)).collect();
    let mut serial = 0u32;
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    if ok != 0 { Some(serial) } else { None }
}

#[cfg(not(windows))]
fn volume_serial() -> Option<u32> {
    None
}

fn machine_info() -> String {
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    format!("{}|{}|{}", name.trim(), volume_serial().unwrap_or(0), std::env::consts::OS)
}

fn derive(domain: &[u8]) -> String {
    let mut info = machine_info();
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(info.as_bytes());
    let digest = hasher.finalize();
    info.zeroize();
    hex::encode_upper(digest)
}

/// 供人工核对/报备的本机识别码（与密钥使用不同的派生域，不包含密钥明文）
#[allow(dead_code)]
pub fn machine_code() -> String {
    derive(CODE_DOMAIN)[..16].to_string()
}

/// 由本机信息生成的授权密钥（XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX）
pub fn expected_key() -> String {
    let hex = derive(KEY_DOMAIN);
    format!("{}-{}-{}-{}", &hex[0..8], &hex[8..16], &hex[16..24], &hex[24..32])
}

pub fn key_path(root: &Path) -> PathBuf {
    root.join(LICENSE_FILE)
}

/// 校验软件根目录的密钥文件是否与当前计算机匹配
#[allow(dead_code)]
pub fn verify(root: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string(key_path(root)) else {
        return false;
    };
    let stored = content.trim().to_ascii_uppercase();
    !stored.is_empty() && stored == expected_key()
}

/// 注册机调用：按当前计算机信息写出密钥文件
#[allow(dead_code)]
pub fn generate_key_file(root: &Path) -> Result<String, String> {
    let key = expected_key();
    std::fs::write(key_path(root), format!("{key}\n"))
        .map_err(|e| format!("写入密钥文件失败: {e}"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_stable_and_well_formed() {
        let key = expected_key();
        let groups: Vec<&str> = key.split('-').collect();
        assert_eq!(groups.len(), 4);
        assert!(groups.iter().all(|g| g.len() == 8 && g.chars().all(|c| c.is_ascii_hexdigit())));
        assert_eq!(key, expected_key());
        assert_eq!(machine_code().len(), 16);
        assert_ne!(machine_code(), &key[..16]);
    }

    #[test]
    fn verify_reads_root_license_file() {
        let dir = std::env::temp_dir().join(format!("fw_mg_license_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!verify(&dir));
        generate_key_file(&dir).unwrap();
        assert!(verify(&dir));
        std::fs::write(key_path(&dir), "WRONG-KEY").unwrap();
        assert!(!verify(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
