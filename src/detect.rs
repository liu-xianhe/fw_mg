//! 基于芯片调试寄存器的型号自动识别：覆盖 STM32 / GD32 / AT32。
//! 只读寄存器，全程内存完成，不产生任何本地文件。

use probe_rs::config::Registry;
use probe_rs::{MemoryInterface, Session};

const CPUID_ADDR: u64 = 0xE000_ED00;
const DBGMCU_IDCODE_ADDR: u64 = 0xE004_2000;
const FLASH_SIZE_ADDR: u64 = 0x1FFF_F7E0; // F1 / F3 / F4 / GD32 / AT32 信息块容量寄存器
const INFO_BLOCK_ADDR: u64 = 0x1FFF_F7F0; // AT32 PROJECT ID 位于该字最高字节 (0x1FFFF7F3)

#[derive(Clone, Copy, Debug)]
pub struct ChipFingerprint {
    pub cpuid: u32,
    pub dbgmcu: u32,
    pub flash_kb: u16,
    pub project_id: u8,
}

impl ChipFingerprint {
    pub fn dev_id(&self) -> u16 {
        (self.dbgmcu & 0x0FFF) as u16
    }

    pub fn rev_id(&self) -> u16 {
        (self.dbgmcu >> 16) as u16
    }

    pub fn at32_id(&self) -> u64 {
        ((self.project_id as u64) << 32) | (self.dbgmcu as u64)
    }

    /// GD32 的 REV_ID 高字节固定为 0x13（与 STM32 的 0x10 / 0x20 区分）
    pub fn is_gd32(&self) -> bool {
        self.dbgmcu != 0 && (self.rev_id() & 0xFF00) == 0x1300
    }

    fn is_m3(&self) -> bool {
        (self.cpuid & 0xFFFF_FFF0) == 0x412F_C230
            || (self.cpuid & 0xFFFF_FFF0) == 0x411F_C230
            || (self.cpuid & 0xFFFF_FFF0) == 0x410F_C230
    }

    fn is_m4(&self) -> bool {
        (self.cpuid & 0xFFFF_FFF0) == 0x410F_C240
            || (self.cpuid & 0xFFFF_FFF0) == 0x411F_C240
            || (self.cpuid & 0xFFFF_FFF0) == 0x412F_C240
    }
}

/// 从已连接的调试会话读取芯片电子签名
pub fn read_fingerprint(session: &mut Session) -> Option<ChipFingerprint> {
    let mut core = session.core(0).ok()?;
    let cpuid = core.read_word_32(CPUID_ADDR).ok()?;
    let dbgmcu = core.read_word_32(DBGMCU_IDCODE_ADDR).ok()?;
    let flash_kb = (core.read_word_32(FLASH_SIZE_ADDR).ok()? & 0xFFFF) as u16;
    let project_id = ((core.read_word_32(INFO_BLOCK_ADDR).ok()? >> 24) & 0xFF) as u8;
    Some(ChipFingerprint { cpuid, dbgmcu, flash_kb, project_id })
}

/// AT32 官方 AN0016 PID/UID 型号对照表：(PROJECT_ID << 32 | DEVICE_ID, 型号)
const AT32_ID_TABLE: &[(u64, &str)] = &[
    (0x0000000270050240, "AT32F403ZCT6"),
    (0x0000000270050241, "AT32F403VCT6"),
    (0x0000000270050242, "AT32F403RCT6"),
    (0x0000000270050243, "AT32F403CCT6"),
    (0x0000000270050344, "AT32F403ZGT6"),
    (0x0000000270050345, "AT32F403VGT6"),
    (0x0000000270050346, "AT32F403RGT6"),
    (0x0000000270050347, "AT32F403CGT6"),
    (0x00000002700502C8, "AT32F403ZET6"),
    (0x00000002700502C9, "AT32F403VET6"),
    (0x00000002700502CA, "AT32F403RET6"),
    (0x00000002700502CB, "AT32F403CET6"),
    (0x000000027005034C, "AT32F403CGU6"),
    (0x00000002700502CD, "AT32F403CEU6"),
    (0x000000027005024E, "AT32F403CCU6"),
    (0x0000000470030240, "AT32F413RCT7"),
    (0x00000004700301C1, "AT32F413RBT7"),
    (0x0000000470030242, "AT32F413CCT7"),
    (0x00000004700301C3, "AT32F413CBT7"),
    (0x0000000470030244, "AT32F413KCU7-4"),
    (0x00000004700301C5, "AT32F413KBU7-4"),
    (0x0000000470030106, "AT32F413C8T7"),
    (0x0000000470030247, "AT32F413CCU7"),
    (0x00000004700301C0, "AT32F413CBU7"),
    (0x0000000570030240, "AT32F415RCT7"),
    (0x0000000570030241, "AT32F415CCT7"),
    (0x0000000570030242, "AT32F415KCU7-4"),
    (0x0000000570030243, "AT32F415RCT7-7"),
    (0x00000005700301C4, "AT32F415RBT7"),
    (0x00000005700301C5, "AT32F415CBT7"),
    (0x00000005700301C6, "AT32F415KBU7-4"),
    (0x00000005700301C7, "AT32F415RBT7-7"),
    (0x0000000570030108, "AT32F415R8T7"),
    (0x0000000570030109, "AT32F415C8T7"),
    (0x000000057003010B, "AT32F415R8T7-7"),
    (0x000000057003010A, "AT32F415K8U7-4"),
    (0x00000005700301CD, "AT32F415CBU7"),
    (0x000000057003024C, "AT32F415CCU7"),
    (0x0000000770050240, "AT32F403AVCT7"),
    (0x0000000770050241, "AT32F403ARCT7"),
    (0x0000000770050242, "AT32F403ACCT7"),
    (0x0000000770050243, "AT32F403ACCU7"),
    (0x0000000770050344, "AT32F403AVGT7"),
    (0x0000000770050345, "AT32F403ARGT7"),
    (0x0000000770050346, "AT32F403ACGT7"),
    (0x0000000770050347, "AT32F403ACGU7"),
    (0x00000007700502CD, "AT32F403AVET7"),
    (0x00000007700502CE, "AT32F403ARET7"),
    (0x00000007700503CF, "AT32F403ACET7"),
    (0x00000007700503D0, "AT32F403ACEU7"),
    (0x0000000870050249, "AT32F407VCT7"),
    (0x000000087005024A, "AT32F407RCT7"),
    (0x000000087005034B, "AT32F407VGT7"),
    (0x000000087005034C, "AT32F407RGT7"),
    (0x00000008700502D1, "AT32F407VET7"),
    (0x00000008700502D2, "AT32F407RET7"),
    (0x0000000950020101, "AT32F421K8T7"),
    (0x0000000950020102, "AT32F421K8U7"),
    (0x0000000950020104, "AT32F421F8U7"),
    (0x0000000950020105, "AT32F421F8P7"),
    (0x0000000950020087, "AT32F421K6T7"),
    (0x0000000950020088, "AT32F421K6U7"),
    (0x000000095002008A, "AT32F421F6U7"),
    (0x000000095002008B, "AT32F421F6P7"),
    (0x000000095001000D, "AT32F421K4T7"),
    (0x000000095001000E, "AT32F421K4U7"),
    (0x0000000950010010, "AT32F421F4U7"),
    (0x0000000950010011, "AT32F421F4P7"),
    (0x0000000950020112, "AT32F421G8U7"),
    (0x0000000950020093, "AT32F421G6U7"),
    (0x0000000950010014, "AT32F421G4U7"),
    (0x0000000950020115, "AT32F421PF8P7"),
    (0x0000000950010016, "AT32F421PF4P7"),
];

/// 根据 AT32 PID/UID 精确查表
pub fn at32_model_from_id(id: u64) -> Option<&'static str> {
    AT32_ID_TABLE.iter().find(|(key, _)| *key == id).map(|(_, name)| *name)
}

fn target_flash_kb(reg: &Registry, name: &str) -> Option<u16> {
    let target = reg.get_target_by_name(name).ok()?;
    let kb: u64 = target
        .memory_map
        .iter()
        .filter_map(|r| r.as_nvm_region())
        .filter(|r| !r.is_alias)
        .map(|r| (r.range.end - r.range.start) / 1024)
        .sum();
    if kb > 0 && kb <= u16::MAX as u64 { Some(kb as u16) } else { None }
}

/// 在给定型号前缀中按 Flash 容量查找可加载的芯片型号
pub fn find_by_prefix_and_flash(
    reg: &Registry,
    prefixes: &[&str],
    flash_kb: u16,
) -> Option<String> {
    if flash_kb == 0 || flash_kb > 4096 {
        return None;
    }
    let chips = crate::flash::available_chips();
    for &prefix in prefixes {
        for name in chips.iter().filter(|n| n.starts_with(prefix)) {
            if target_flash_kb(reg, name) == Some(flash_kb) {
                return Some(name.clone());
            }
        }
    }
    None
}

/// 依据寄存器指纹推断具体型号
pub fn identify_from_fingerprint(reg: &Registry, fp: &ChipFingerprint) -> Option<String> {
    // 1. AT32：PID/UID 官方表可精确到封装与 Flash 容量
    if let Some(name) = at32_model_from_id(fp.at32_id()) {
        if reg.get_target_by_name(name).is_ok() {
            return Some(name.to_string());
        }
    }
    // AT32 新型号未收录进 AN0016 时，按 DEVICE_ID 高字节 + 系列前缀 + 容量推导
    let at32_project = fp.project_id;
    if (fp.dbgmcu >> 28) == 0x5 || (fp.dbgmcu >> 28) == 0x7 {
        let prefixes: &[&str] = match at32_project {
            0x02 => &["AT32F403"],
            0x04 => &["AT32F413"],
            0x05 => &["AT32F415"],
            0x07 => &["AT32F403A"],
            0x08 => &["AT32F407"],
            0x09 => &["AT32F421"],
            _ => &["AT32"],
        };
        if let Some(name) = find_by_prefix_and_flash(reg, prefixes, fp.flash_kb) {
            return Some(name);
        }
        if let Some(name) = find_by_prefix_and_flash(reg, &["AT32"], fp.flash_kb) {
            return Some(name);
        }
    }

    // 2. GD32：REV_ID 高字节 0x13 为兆易创新特征，联用 DEV_ID / CPUID / 容量定位型号
    if fp.is_gd32() {
        let prefixes: &[&str] = if fp.is_m3() {
            if fp.rev_id() == 0x1303 {
                &["GD32F130", "GD32F150", "GD32F170", "GD32F1x0"]
            } else if fp.dev_id() == 0x430 {
                &["GD32F103"]
            } else {
                &["GD32F103", "GD32F101", "GD32F105", "GD32F107", "GD32E103", "GD32C103"]
            }
        } else if fp.is_m4() {
            if fp.dev_id() == 0x430 {
                if fp.flash_kb <= 128 {
                    &["GD32E103", "GD32C103", "GD32F310", "GD32F330", "GD32F350"]
                } else {
                    &["GD32F303", "GD32F305", "GD32F307", "GD32F30x"]
                }
            } else {
                &["GD32F403", "GD32F405", "GD32F407", "GD32F415", "GD32F417", "GD32F4xx"]
            }
        } else {
            &["GD32E230", "GD32E503", "GD32E505", "GD32"]
        };
        if let Some(name) = find_by_prefix_and_flash(reg, prefixes, fp.flash_kb) {
            return Some(name);
        }
        // 部分 GD32 系列的容量寄存器地址不同，退化为按前缀选常见型号
        for &prefix in prefixes {
            if let Some(name) = crate::flash::available_chips().iter().find(|n| n.starts_with(prefix)) {
                if reg.get_target_by_name(name).is_ok() {
                    return Some(name.clone());
                }
            }
        }
    }

    // 3. STM32F1：DEV_ID 0x410 且 REV_ID 高字节非 0x13（保持已验证的识别行为）
    if fp.dev_id() == 0x410 && (fp.rev_id() & 0xFF00) != 0x1300 {
        let prefixes = &["STM32F103", "STM32F101", "STM32F100", "STM32F105", "STM32F107"];
        if let Some(name) = find_by_prefix_and_flash(reg, prefixes, fp.flash_kb) {
            return Some(name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at32_table_matches_official_ids() {
        assert_eq!(at32_model_from_id(0x0000000770050241), Some("AT32F403ARCT7"));
        assert_eq!(at32_model_from_id(0x0000000870050249), Some("AT32F407VCT7"));
        assert_eq!(at32_model_from_id(0x0000000950020101), Some("AT32F421K8T7"));
        assert_eq!(at32_model_from_id(0x0000000270050240), Some("AT32F403ZCT6"));
        assert_eq!(at32_model_from_id(0x0000000100000000), None);
    }

    #[test]
    fn gd32_and_stm32_fingerprints_are_distinguished() {
        let reg = Registry::from_builtin_families();
        // STM32F103C8 实测指纹：Cortex-M3 r1p1, DEV_ID 0x410, REV_ID 0x2003, 64KB
        let stm32 = ChipFingerprint {
            cpuid: 0x411F_C231,
            dbgmcu: 0x2003_0410,
            flash_kb: 64,
            project_id: 0x00,
        };
        assert!(!stm32.is_gd32());
        assert_eq!(identify_from_fingerprint(&reg, &stm32).as_deref(), Some("STM32F103C8"));

        // GD32F103C8T6 实测指纹：Cortex-M3 r2p1, DEV_ID 0x410, REV_ID 0x1309, 64KB
        let gd32 = ChipFingerprint {
            cpuid: 0x412F_C231,
            dbgmcu: 0x1309_0410,
            flash_kb: 64,
            project_id: 0x00,
        };
        assert!(gd32.is_gd32());
        assert_eq!(identify_from_fingerprint(&reg, &gd32).as_deref(), Some("GD32F103C8"));

        // GD32F130C8T6 实测指纹：DEV_ID 0x410, REV_ID 0x1303, 64KB
        let gd32f130 = ChipFingerprint {
            cpuid: 0x412F_C231,
            dbgmcu: 0x1303_0410,
            flash_kb: 64,
            project_id: 0x00,
        };
        assert_eq!(identify_from_fingerprint(&reg, &gd32f130).as_deref(), Some("GD32F130C8"));

        // AT32F403ARCT7 官方 PID/UID
        let at32 = ChipFingerprint {
            cpuid: 0x410F_C241,
            dbgmcu: 0x7005_0241,
            flash_kb: 256,
            project_id: 0x07,
        };
        assert_eq!(identify_from_fingerprint(&reg, &at32).as_deref(), Some("AT32F403ARCT7"));
    }
}
