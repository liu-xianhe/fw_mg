//! fwpkg 文件格式：参数块与固件块分别 zstd 压缩 + AES-256-GCM 加密。
//! 全流程在内存中完成，解包/打包不产生任何临时文件。
//!
//! 布局（小端）：
//!   [0..8]   magic  = "FWMGPKG1"
//!   [8..12]  version = 1
//!   [12..16] flags   = 0
//!   [16..32] salt[16]（每包随机）
//!   [32..44] nonce[12]（每包随机）
//!   [44..48] params_ct_len : u32
//!   [48..56] fw_ct_len     : u64
//!   [56..]   params_ct || fw_ct
//!
//! 密钥：内嵌混淆主密钥 + 每包随机 salt 经 HKDF-SHA256 派生；
//! 参数与固件使用不同 info 与不同 nonce，整段头部作为 AEAD 附加数据防篡改。

use crate::config::ParameterFile;
use aes_gcm::{
    Aes256Gcm, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"FWMGPKG1";
const VERSION: u32 = 1;
const HEADER_LEN: usize = 56;
const TAG_LEN: usize = 16;
const COMPRESS_LEVEL: i32 = 3;

const INFO_PARAMS: &[u8] = b"fw_mg.fwpkg.params.v1";
const INFO_FIRMWARE: &[u8] = b"fw_mg.fwpkg.firmware.v1";

/// 内嵌的混淆密钥种子（编译进程序，明文不直接出现在二进制中）
const KEY_SEED: [u8; 32] = [
    0x3a, 0x9f, 0x12, 0xc7, 0x64, 0x0e, 0xb8, 0x51, 0x7d, 0x2c, 0xe4, 0x90, 0x1b, 0xf6, 0x83,
    0x45, 0xaa, 0x08, 0xd2, 0x6e, 0x39, 0xbc, 0x7f, 0x15, 0x94, 0x5a, 0xe1, 0xb0, 0x4c, 0x26,
    0xdf, 0x73,
];

#[derive(Debug)]
pub enum PkgError {
    InvalidHeader,
    UnsupportedVersion(u32),
    LengthMismatch,
    Decompress(String),
    Decrypt,
    InvalidParams(String),
}

impl fmt::Display for PkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader => write!(f, "不是有效的 fwpkg 文件（文件头校验失败）"),
            Self::UnsupportedVersion(v) => write!(f, "不支持的 fwpkg 版本: {v}"),
            Self::LengthMismatch => write!(f, "fwpkg 数据长度异常或文件已损坏"),
            Self::Decompress(s) => write!(f, "解压失败: {s}"),
            Self::Decrypt => write!(f, "解密失败：密钥不匹配或文件已被篡改"),
            Self::InvalidParams(s) => write!(f, "参数解析失败: {s}"),
        }
    }
}

impl std::error::Error for PkgError {}

fn master_key() -> [u8; 32] {
    let mask = Sha256::digest(b"fw_mg::embedded::master-key::obfuscation-v1");
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = KEY_SEED[i] ^ mask[i];
    }
    key
}

fn derive_key(salt: &[u8; 16], info: &[u8]) -> Result<[u8; 32], PkgError> {
    let mut ikm = master_key();
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    ikm.zeroize();
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).map_err(|_| PkgError::Decrypt)?;
    Ok(okm)
}

fn xor_nonce(nonce: &[u8; 12], delta: u8) -> [u8; 12] {
    let mut out = *nonce;
    out[0] ^= delta;
    out
}

fn compress(plain: &[u8]) -> Result<Vec<u8>, PkgError> {
    zstd::bulk::compress(plain, COMPRESS_LEVEL).map_err(|e| PkgError::Decompress(e.to_string()))
}

fn encrypt_compressed(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], compressed: &[u8]) -> Result<Vec<u8>, PkgError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: compressed, aad })
        .map_err(|_| PkgError::Decrypt)
}

fn decrypt_chunk(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, PkgError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut compressed = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| PkgError::Decrypt)?;
    let plain = zstd::bulk::decompress(&compressed, 128 * 1024 * 1024)
        .map_err(|e| PkgError::Decompress(e.to_string()))?;
    compressed.zeroize();
    // 防御性：缓冲区归零由调用方在完成烧写后执行
    Ok(plain)
}

fn split_header(data: &[u8]) -> Result<(&[u8; 16], &[u8; 12], &[u8], &[u8]), PkgError> {
    if data.len() < HEADER_LEN || &data[0..8] != MAGIC {
        return Err(PkgError::InvalidHeader);
    }
    let version = u32::from_le_bytes(data[8..12].try_into().unwrap());
    if version != VERSION {
        return Err(PkgError::UnsupportedVersion(version));
    }
    let salt: &[u8; 16] = data[16..32].try_into().unwrap();
    let nonce: &[u8; 12] = data[32..44].try_into().unwrap();
    let params_len = u32::from_le_bytes(data[44..48].try_into().unwrap()) as usize;
    let fw_len = u64::from_le_bytes(data[48..56].try_into().unwrap()) as usize;
    if params_len < TAG_LEN || fw_len < TAG_LEN {
        return Err(PkgError::LengthMismatch);
    }
    let body = &data[HEADER_LEN..];
    let total = params_len.checked_add(fw_len).ok_or(PkgError::LengthMismatch)?;
    if body.len() != total {
        return Err(PkgError::LengthMismatch);
    }
    Ok((salt, nonce, &body[..params_len], &body[params_len..]))
}

/// 将参数文件与固件打包为加密的 fwpkg 字节流（纯内存）
pub fn pack(parameter_file: &ParameterFile, firmware: &[u8]) -> Result<Vec<u8>, PkgError> {
    let mut params_json = parameter_file.to_json_pretty().map_err(|e| PkgError::InvalidParams(e.to_string()))?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);

    let mut header = [0u8; HEADER_LEN];
    header[0..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&VERSION.to_le_bytes());
    header[12..16].copy_from_slice(&0u32.to_le_bytes());
    header[16..32].copy_from_slice(&salt);
    header[32..44].copy_from_slice(&nonce);

    let mut key_params = derive_key(&salt, INFO_PARAMS)?;
    let mut key_fw = derive_key(&salt, INFO_FIRMWARE)?;
    let nonce_params = xor_nonce(&nonce, 1);
    let nonce_fw = xor_nonce(&nonce, 2);

    // 先压缩以确定密文长度，写入完整头部后再加密（整个头部作为 AEAD 附加数据）
    let mut params_compressed = compress(&params_json)?;
    let mut fw_compressed = compress(firmware)?;
    params_json.zeroize();
    header[44..48].copy_from_slice(&((params_compressed.len() + TAG_LEN) as u32).to_le_bytes());
    header[48..56].copy_from_slice(&((fw_compressed.len() + TAG_LEN) as u64).to_le_bytes());

    let params_ct = encrypt_compressed(&key_params, &nonce_params, &header, &params_compressed)?;
    let fw_ct = encrypt_compressed(&key_fw, &nonce_fw, &header, &fw_compressed)?;
    params_compressed.zeroize();
    fw_compressed.zeroize();
    key_params.zeroize();
    key_fw.zeroize();
    salt.zeroize();
    nonce.zeroize();

    let mut out = Vec::with_capacity(HEADER_LEN + params_ct.len() + fw_ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&params_ct);
    out.extend_from_slice(&fw_ct);
    header.zeroize();
    Ok(out)
}

/// 仅解密参数块（用于固件树展示，无需解压整个固件）
#[allow(dead_code)]
pub fn read_params(data: &[u8]) -> Result<ParameterFile, PkgError> {
    let (salt, nonce, params_ct, _) = split_header(data)?;
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&data[..HEADER_LEN]);
    let mut key = derive_key(salt, INFO_PARAMS)?;
    let nonce_params = xor_nonce(nonce, 1);
    let json = decrypt_chunk(&key, &nonce_params, &header, params_ct)?;
    key.zeroize();
    header.zeroize();
    ParameterFile::from_json(&json).map_err(|e| PkgError::InvalidParams(e.to_string()))
}

/// 仅从文件读取头部与参数块并解密（零临时文件，避免为显示目录树读取整个固件）
pub fn read_params_from_file(path: &std::path::Path) -> Result<ParameterFile, PkgError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).map_err(|_| PkgError::InvalidHeader)?;
    let mut header = [0u8; HEADER_LEN];
    if file.read_exact(&mut header).is_err() {
        return Err(PkgError::InvalidHeader);
    }
    if &header[0..8] != MAGIC {
        return Err(PkgError::InvalidHeader);
    }
    let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
    if version != VERSION {
        return Err(PkgError::UnsupportedVersion(version));
    }
    let salt: &[u8; 16] = header[16..32].try_into().unwrap();
    let nonce: &[u8; 12] = header[32..44].try_into().unwrap();
    let params_len = u32::from_le_bytes(header[44..48].try_into().unwrap()) as usize;
    let fw_len = u64::from_le_bytes(header[48..56].try_into().unwrap()) as usize;
    if params_len < TAG_LEN || fw_len < TAG_LEN {
        return Err(PkgError::LengthMismatch);
    }
    let file_len = file.metadata().map_err(|_| PkgError::InvalidHeader)?.len() as usize;
    if file_len != HEADER_LEN + params_len + fw_len {
        return Err(PkgError::LengthMismatch);
    }
    let mut params_ct = vec![0u8; params_len];
    file.read_exact(&mut params_ct).map_err(|_| PkgError::LengthMismatch)?;
    let _ = file.seek(SeekFrom::Start(0));
    let mut key = derive_key(salt, INFO_PARAMS)?;
    let nonce_params = xor_nonce(nonce, 1);
    let json = decrypt_chunk(&key, &nonce_params, &header, &params_ct)?;
    params_ct.zeroize();
    key.zeroize();
    header.zeroize();
    ParameterFile::from_json(&json).map_err(|e| PkgError::InvalidParams(e.to_string()))
}

/// 在内存中解包全部内容（参数 + 固件）；调用方使用完固件后应清零
pub fn unpack(data: &[u8]) -> Result<(ParameterFile, Vec<u8>), PkgError> {
    let (salt, nonce, params_ct, fw_ct) = split_header(data)?;
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&data[..HEADER_LEN]);
    let mut key_params = derive_key(salt, INFO_PARAMS)?;
    let mut key_fw = derive_key(salt, INFO_FIRMWARE)?;
    let nonce_params = xor_nonce(nonce, 1);
    let nonce_fw = xor_nonce(nonce, 2);

    let json = decrypt_chunk(&key_params, &nonce_params, &header, params_ct)?;
    let firmware = decrypt_chunk(&key_fw, &nonce_fw, &header, fw_ct)?;
    key_params.zeroize();
    key_fw.zeroize();
    header.zeroize();

    let params = ParameterFile::from_json(&json).map_err(|e| PkgError::InvalidParams(e.to_string()))?;
    Ok((params, firmware))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FlashParams;

    #[test]
    fn pack_unpack_roundtrip() {
        let fw: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        let params = ParameterFile::new("app.bin", &fw, FlashParams::default());
        let pkg = pack(&params, &fw).unwrap();
        assert_eq!(&pkg[0..8], MAGIC);

        let p = read_params(&pkg).unwrap();
        assert_eq!(p.firmware_sha256, params.firmware_sha256);
        assert_eq!(p.firmware_size, fw.len() as u64);

        let (p2, fw2) = unpack(&pkg).unwrap();
        assert_eq!(p2.firmware_sha256, params.firmware_sha256);
        assert_eq!(fw2, fw);

        // 篡改尾部应导致解密失败
        let mut bad = pkg.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(unpack(&bad).is_err());
    }
}
