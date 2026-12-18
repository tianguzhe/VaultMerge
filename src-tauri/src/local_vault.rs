//! Portable encrypted snapshots of the Bitwarden export, never a login/session cache.
use crate::{dedup::VaultSession, export, models::zeroize_json_value, parsers};
use argon2::{Algorithm, Argon2, Params, Version};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroizing;

// v1: magic/version | 16-byte salt | 12-byte nonce | ciphertext | GCM tag.
// Parameters are fixed by the version, never read from untrusted input.
const MAGIC: &[u8; 8] = b"VMVAULT\x01";
const HEADER: usize = 36;
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const INVALID: &str = "备份口令不正确或文件损坏";

fn key(password: &str, salt: &[u8]) -> Result<LessSafeKey, String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| "参数无效")?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, bytes.as_mut())
        .map_err(|_| "无法生成备份密钥")?;
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, bytes.as_ref()).map_err(|_| "备份密钥无效")?,
    ))
}

fn nonce(header: &[u8]) -> Nonce {
    Nonce::assume_unique_for_key(header[24..HEADER].try_into().unwrap())
}

/// Serializes a non-empty workspace for [`seal`]. Callers hold the session lock only for this
/// step, so the slow Argon2 derivation and file write in `seal` do not block other commands.
pub fn plaintext(session: &VaultSession) -> Result<Zeroizing<Vec<u8>>, String> {
    if session.logins.is_empty() && session.non_logins.is_empty() {
        return Err("当前密码库为空".into());
    }
    serialize(session)
}

// Empty server baselines are valid when creating the first login.
pub(crate) fn save_snapshot(
    session: &VaultSession,
    path: &Path,
    password: &str,
) -> Result<(), String> {
    seal(serialize(session)?, path, password)
}

fn serialize(session: &VaultSession) -> Result<Zeroizing<Vec<u8>>, String> {
    let (mut doc, _) = export::build_bitwarden_export_json(session);
    let data = serde_json::to_vec(&doc);
    zeroize_json_value(&mut doc);
    Ok(Zeroizing::new(data.map_err(|_| "无法序列化密码库")?))
}

/// Encrypts serialized vault JSON and writes it atomically to a `.vmvault` file.
pub fn seal(mut bytes: Zeroizing<Vec<u8>>, path: &Path, password: &str) -> Result<(), String> {
    if password.trim().chars().count() < 12 {
        return Err("备份口令至少需要 12 个字符".into());
    }
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("vmvault"))
    {
        return Err("请使用 .vmvault 文件扩展名".into());
    }
    if bytes.len() + HEADER + AES_256_GCM.tag_len() > MAX_BYTES as usize {
        return Err("备份超过 256 MiB 上限".into());
    }
    let mut header = [0u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
    getrandom::getrandom(&mut header[8..]).map_err(|_| "无法生成安全随机数")?;
    let cipher = key(password, &header[8..24])?;
    let tag = cipher
        .seal_in_place_separate_tag(nonce(&header), Aad::from(&header), &mut bytes)
        .map_err(|_| "加密备份失败")?;
    let file = [header.as_slice(), &bytes, tag.as_ref()].concat();
    export::write_file_atomically(path, &file).map_err(|e| format!("保存备份失败：{e}"))
}

pub fn read(path: &Path, password: &str) -> Result<parsers::ParsedVaultFile, String> {
    read_version(path, password).map(|(vault, _)| vault)
}

pub fn read_version(
    path: &Path,
    password: &str,
) -> Result<(parsers::ParsedVaultFile, String), String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| "无法打开备份文件")?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_BYTES)
    {
        return Err("需要不超过 256 MiB 的普通文件".into());
    }
    let mut data = Zeroizing::new(Vec::new());
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| "读取备份失败")?;
    if data.len() < HEADER + AES_256_GCM.tag_len()
        || data.len() > MAX_BYTES as usize
        || !data.starts_with(MAGIC)
    {
        return Err("不支持的 VaultMerge 文件或版本".into());
    }
    let digest = format!("{:x}", Sha256::digest(&*data));
    let (header, sealed) = data.split_at_mut(HEADER);
    let plain = key(password, &header[8..24])?
        .open_in_place(nonce(header), Aad::from(&*header), sealed)
        .map_err(|_| INVALID)?;
    let json = std::str::from_utf8(plain).map_err(|_| INVALID)?;
    parsers::parse_bitwarden_json_str(json, &Uuid::new_v4().to_string(), "本地加密备份", true)
        .map(|vault| (vault, digest))
        .map_err(|_| "备份内容格式无效".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_roundtrip() {
        let path = std::env::temp_dir().join(format!("{}.vmvault", Uuid::new_v4()));
        let mut session = VaultSession::new();
        let input = r#"{
          "encrypted":false,
          "folders":[{"id":"work","name":"Work"}],
          "items":[
            {"type":1,"name":"test-name","folderId":"work","favorite":true,
             "fields":[{"name":"custom","type":1,"value":"example-hidden"}],
             "passwordHistory":[{"lastUsedDate":"2026-01-01T00:00:00Z","password":"example-history"}],
             "login":{"username":"test-user","password":"example-only-secret","totp":"JBSWY3DPEHPK3PXP",
                      "fido2Credentials":[{"credentialId":"example-id","keyValue":"example-passkey","rpId":"example.org"}]}},
            {"type":2,"name":"note","notes":"private-note"}
          ]}"#;
        session.add_parsed_file(
            parsers::parse_bitwarden_json_str(input, "src", "test", true).unwrap(),
        );
        let pass = "only a test password";
        assert!(plaintext(&VaultSession::new()).is_err());
        assert!(seal(plaintext(&session).unwrap(), &path, "short").is_err());
        seal(plaintext(&session).unwrap(), &path, pass).unwrap();
        let first = std::fs::read(&path).unwrap();
        for value in [
            "test-name",
            "example-only-secret",
            "example-hidden",
            "example-history",
            "example-passkey",
            "private-note",
            "JBSWY3DPEHPK3PXP",
        ] {
            assert!(!first.windows(value.len()).any(|w| w == value.as_bytes()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let parsed = read(&path, pass).unwrap();
        assert_eq!(parsed.logins[0].password.as_str(), "example-only-secret");
        let login = &parsed.logins[0];
        assert_eq!(login.folder_name.as_deref(), Some("Work"));
        assert!(login.favorite);
        assert_eq!(
            login.password_history[0].password.as_str(),
            "example-history"
        );
        assert_eq!(
            login.fields[0].value.as_ref().unwrap().as_str(),
            "example-hidden"
        );
        assert_eq!(
            login.fido2_credentials[0]
                .key_value
                .as_ref()
                .unwrap()
                .as_str(),
            "example-passkey"
        );
        assert_eq!(login.totp.as_ref().unwrap().as_str(), "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.non_logins.len(), 1);
        assert!(read(&path, "wrong").is_err());
        seal(plaintext(&session).unwrap(), &path, pass).unwrap();
        let mut second = std::fs::read(&path).unwrap();
        assert_ne!(first, second);
        second[HEADER] ^= 1;
        std::fs::write(&path, &second).unwrap();
        assert!(read(&path, pass).is_err());
        std::fs::write(&path, &second[..12]).unwrap();
        assert!(read(&path, pass).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
