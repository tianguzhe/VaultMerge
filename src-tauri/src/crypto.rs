use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("KDF 参数无效: {0}")]
    InvalidKdfParams(String),
    #[error("密文格式无效: {0}")]
    InvalidCipherString(String),
    #[error("Base64 解码失败: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("HMAC 完整性校验失败（主密码可能错误或数据被篡改）")]
    MacMismatch,
    #[error("AES-CBC 解密或填充校验失败")]
    DecryptFailed,
    #[error("解密结果不是有效 UTF-8 文本")]
    InvalidUtf8,
    #[error("随机 IV 生成失败: {0}")]
    RandomFailed(String),
    #[error("不支持的密文类型: {0}")]
    UnsupportedCipherType(String),
    #[error("密文类型与密钥类型不匹配（拒绝无 MAC 的 type 0 密文以防降级攻击）")]
    KeyTypeMismatch,
}

#[derive(Debug, Clone)]
pub enum KdfParams {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mb: u32,
        parallelism: u32,
    },
}

impl KdfParams {
    /// Rejects parameters outside the bounds official Bitwarden clients accept from prelogin
    /// (`kdf-config.ts`; PBKDF2 floor is the prelogin minimum of 5,000). KDF parameters come from
    /// the server, so without this a malicious or MITM server could send `iterations = 1` to make
    /// the master password hash we submit trivially crackable, or a huge Argon2 memory cost to
    /// exhaust client RAM.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let check = |name: &str, value: u32, min: u32, max: u32| {
            if (min..=max).contains(&value) {
                Ok(())
            } else {
                Err(CryptoError::InvalidKdfParams(format!(
                    "{name} = {value} 超出 Bitwarden 官方允许范围 {min}–{max}，已拒绝（服务器可能被篡改）"
                )))
            }
        };
        match *self {
            KdfParams::Pbkdf2Sha256 { iterations } => {
                check("PBKDF2 迭代次数", iterations, 5_000, 2_000_000)
            }
            KdfParams::Argon2id {
                iterations,
                memory_mb,
                parallelism,
            } => {
                check("Argon2 迭代次数", iterations, 2, 10)?;
                check("Argon2 内存 (MB)", memory_mb, 16, 1024)?;
                check("Argon2 并行度", parallelism, 1, 16)
            }
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED MasterKey]")
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    enc_key: [u8; 32],
    mac_key: Option<[u8; 32]>,
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED SymmetricKey]")
    }
}

impl SymmetricKey {
    /// Generates a cryptographically random 64-byte `(enc_key || mac_key)` and returns
    /// both the `SymmetricKey` and its encrypted Bitwarden CipherString wrapped by `wrapping_key`.
    pub fn generate_wrapped(wrapping_key: &SymmetricKey) -> Result<(Self, String), CryptoError> {
        let mut raw = [0u8; 64];
        getrandom::getrandom(&mut raw).map_err(|e| CryptoError::RandomFailed(e.to_string()))?;
        let wrapped = encrypt_bytes(&raw, wrapping_key);
        let key = Self::from_raw_bytes(&raw);
        raw.zeroize();
        Ok((key?, wrapped?))
    }

    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            64 => {
                let mut enc = [0u8; 32];
                let mut mac = [0u8; 32];
                enc.copy_from_slice(&bytes[..32]);
                mac.copy_from_slice(&bytes[32..64]);
                Ok(Self {
                    enc_key: enc,
                    mac_key: Some(mac),
                })
            }
            32 => {
                let mut enc = [0u8; 32];
                enc.copy_from_slice(bytes);
                Ok(Self {
                    enc_key: enc,
                    mac_key: None,
                })
            }
            n => Err(CryptoError::InvalidCipherString(format!(
                "解密后的对称密钥长度异常（期望 64 或 32 字节，实际 {n} 字节）"
            ))),
        }
    }
}

/// Derives the 32-byte Bitwarden Master Key using PBKDF2-SHA256 (kdf=0) or Argon2id (kdf=1).
pub fn derive_master_key(
    master_password: &str,
    email: &str,
    kdf: &KdfParams,
) -> Result<MasterKey, CryptoError> {
    kdf.validate()?;
    let normalized_email = email.trim().to_lowercase();
    let mut key = [0u8; 32];

    match *kdf {
        KdfParams::Pbkdf2Sha256 { iterations } => {
            pbkdf2_hmac::<Sha256>(
                master_password.as_bytes(),
                normalized_email.as_bytes(),
                iterations,
                &mut key,
            );
        }
        KdfParams::Argon2id {
            iterations,
            memory_mb,
            parallelism,
        } => {
            let m_cost_kib = memory_mb
                .checked_mul(1024)
                .ok_or_else(|| CryptoError::InvalidKdfParams("Argon2 内存参数溢出".to_string()))?;
            let params = Params::new(m_cost_kib, iterations, parallelism, Some(32))
                .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            // Bitwarden hashes the lowercase email with SHA-256 as the 32-byte Argon2id salt
            let salt_hash = Sha256::digest(normalized_email.as_bytes());
            argon2
                .hash_password_into(master_password.as_bytes(), &salt_hash, &mut key)
                .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;
        }
    }

    Ok(MasterKey(key))
}

/// Derives the Base64-encoded Master Password Hash sent to `/identity/connect/token`.
pub fn derive_master_password_hash(master_key: &MasterKey, master_password: &str) -> String {
    let mut hash = [0u8; 32];
    pbkdf2_hmac::<Sha256>(&master_key.0, master_password.as_bytes(), 1, &mut hash);
    let encoded = B64.encode(hash);
    hash.zeroize();
    encoded
}

/// Stretches the 32-byte Master Key into 64-byte `(enc_key, mac_key)` via RFC 5869 HKDF-Expand.
pub fn stretch_master_key(master_key: &MasterKey) -> Result<SymmetricKey, CryptoError> {
    let hk = Hkdf::<Sha256>::from_prk(&master_key.0)
        .map_err(|_| CryptoError::InvalidKdfParams("HKDF PRK 长度无效".to_string()))?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hk.expand(b"enc", &mut enc_key)
        .map_err(|_| CryptoError::InvalidKdfParams("HKDF expand enc 失败".to_string()))?;
    hk.expand(b"mac", &mut mac_key)
        .map_err(|_| CryptoError::InvalidKdfParams("HKDF expand mac 失败".to_string()))?;
    Ok(SymmetricKey {
        enc_key,
        mac_key: Some(mac_key),
    })
}

/// Decrypts the server's `Key` (Protected Symmetric Key) into the user's vault `SymmetricKey`.
pub fn decrypt_user_symmetric_key(
    protected_key_cipher: &str,
    stretched_master_key: &SymmetricKey,
) -> Result<SymmetricKey, CryptoError> {
    let mut raw = decrypt_cipher_bytes(protected_key_cipher, stretched_master_key)?;
    let result = SymmetricKey::from_raw_bytes(&raw);
    raw.zeroize();
    result
}

/// Decrypts a Bitwarden CipherString (`2.<iv>|<ct>|<mac>` or legacy `0.<iv>|<ct>`) to raw bytes.
pub fn decrypt_cipher_bytes(
    cipher_str: &str,
    key: &SymmetricKey,
) -> Result<Vec<u8>, CryptoError> {
    let (enc_type, body) = cipher_str.split_once('.').ok_or_else(|| {
        CryptoError::InvalidCipherString("缺少密文类型前缀（应为 2.xxx 或 0.xxx）".to_string())
    })?;

    match enc_type {
        "2" => {
            let parts: Vec<&str> = body.split('|').collect();
            if parts.len() != 3 {
                return Err(CryptoError::InvalidCipherString(
                    "Type 2 密文段数不为 3".to_string(),
                ));
            }
            let iv = B64.decode(parts[0])?;
            let ct = B64.decode(parts[1])?;
            let mac = B64.decode(parts[2])?;

            if iv.len() != 16 || mac.len() != 32 {
                return Err(CryptoError::InvalidCipherString(
                    "IV 或 MAC 字节长度无效".to_string(),
                ));
            }

            let mac_key = key.mac_key.as_ref().ok_or(CryptoError::MacMismatch)?;
            let mut verifier =
                HmacSha256::new_from_slice(mac_key).map_err(|_| CryptoError::MacMismatch)?;
            verifier.update(&iv);
            verifier.update(&ct);
            verifier
                .verify_slice(&mac)
                .map_err(|_| CryptoError::MacMismatch)?;

            let dec = Aes256CbcDec::new_from_slices(&key.enc_key, &iv)
                .map_err(|_| CryptoError::DecryptFailed)?;
            dec.decrypt_padded_vec_mut::<Pkcs7>(&ct)
                .map_err(|_| CryptoError::DecryptFailed)
        }
        "0" => {
            // Type 0 has no MAC. Accepting it with a MAC-bearing key would let anyone strip the
            // MAC off a type 2 string and bypass integrity checks; the official SDK returns
            // WrongKeyType for this pair (`test_decrypt_downgrade_encstring_prevention`).
            if key.mac_key.is_some() {
                return Err(CryptoError::KeyTypeMismatch);
            }
            let parts: Vec<&str> = body.split('|').collect();
            if parts.len() != 2 {
                return Err(CryptoError::InvalidCipherString(
                    "Type 0 密文段数不为 2".to_string(),
                ));
            }
            let iv = B64.decode(parts[0])?;
            let ct = B64.decode(parts[1])?;
            if iv.len() != 16 {
                return Err(CryptoError::InvalidCipherString("IV 长度无效".to_string()));
            }
            let dec = Aes256CbcDec::new_from_slices(&key.enc_key, &iv)
                .map_err(|_| CryptoError::DecryptFailed)?;
            dec.decrypt_padded_vec_mut::<Pkcs7>(&ct)
                .map_err(|_| CryptoError::DecryptFailed)
        }
        other => Err(CryptoError::UnsupportedCipherType(other.to_string())),
    }
}

/// Decrypts a Bitwarden CipherString to a UTF-8 `String`.
pub fn decrypt_string(cipher_str: &str, key: &SymmetricKey) -> Result<String, CryptoError> {
    let mut bytes = decrypt_cipher_bytes(cipher_str, key)?;
    match String::from_utf8(bytes.clone()) {
        Ok(s) => {
            bytes.zeroize();
            Ok(s)
        }
        Err(_) => {
            bytes.zeroize();
            Err(CryptoError::InvalidUtf8)
        }
    }
}

/// Encrypts raw bytes into a Bitwarden Type 2 CipherString (`2.<iv>|<ct>|<mac>`).
pub fn encrypt_bytes(plaintext: &[u8], key: &SymmetricKey) -> Result<String, CryptoError> {
    let mac_key = key.mac_key.as_ref().ok_or_else(|| {
        CryptoError::InvalidKdfParams("缺少 MAC 密钥，无法执行 Type 2 认证加密".to_string())
    })?;

    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut iv).map_err(|e| CryptoError::RandomFailed(e.to_string()))?;

    let enc = Aes256CbcEnc::new_from_slices(&key.enc_key, &iv)
        .map_err(|_| CryptoError::DecryptFailed)?;
    let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut signer = HmacSha256::new_from_slice(mac_key).map_err(|_| CryptoError::MacMismatch)?;
    signer.update(&iv);
    signer.update(&ct);
    let mac = signer.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(&ct),
        B64.encode(mac)
    ))
}

/// Encrypts a UTF-8 string into a Bitwarden Type 2 CipherString.
pub fn encrypt_string(plaintext: &str, key: &SymmetricKey) -> Result<String, CryptoError> {
    encrypt_bytes(plaintext.as_bytes(), key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pbkdf2_and_hkdf_and_cipherstring_roundtrip() {
        let kdf = KdfParams::Pbkdf2Sha256 { iterations: 5000 };
        let mk = derive_master_key("correct horse battery staple", "Alice@Example.com", &kdf)
            .expect("pbkdf2 derivation");
        let hash1 = derive_master_password_hash(&mk, "correct horse battery staple");
        assert!(!hash1.is_empty());

        // Email normalization must produce identical master key
        let mk2 = derive_master_key("correct horse battery staple", "  alice@example.com ", &kdf)
            .expect("pbkdf2 derivation 2");
        assert_eq!(mk.0, mk2.0);

        let stretched = stretch_master_key(&mk).expect("stretch");

        // Simulate wrapping a 64-byte random user symmetric key
        let mut raw_user_key = [0u8; 64];
        getrandom::getrandom(&mut raw_user_key).unwrap();
        let protected = encrypt_bytes(&raw_user_key, &stretched).unwrap();
        assert!(protected.starts_with("2."));

        let unwrapped = decrypt_user_symmetric_key(&protected, &stretched).unwrap();
        assert_eq!(unwrapped.enc_key, raw_user_key[..32]);
        assert_eq!(unwrapped.mac_key.unwrap(), raw_user_key[32..64]);

        // Encrypt & decrypt UTF-8 secret with user symmetric key
        let secret = "My-Super-Secret-密码-2026!";
        let ct = encrypt_string(secret, &unwrapped).unwrap();
        let pt = decrypt_string(&ct, &unwrapped).unwrap();
        assert_eq!(pt, secret);

        // Tampering with a MAC byte must fail constant-time HMAC verification
        let (prefix, body) = ct.split_once('.').unwrap();
        let parts: Vec<&str> = body.split('|').collect();
        let mut mac_bytes = B64.decode(parts[2]).unwrap();
        mac_bytes[0] ^= 0x01;
        let tampered = format!("{prefix}.{}|{}|{}", parts[0], parts[1], B64.encode(&mac_bytes));
        assert!(matches!(
            decrypt_string(&tampered, &unwrapped),
            Err(CryptoError::MacMismatch)
        ));
    }

    #[test]
    fn test_argon2id_derivation_and_roundtrip() {
        let kdf = KdfParams::Argon2id {
            iterations: 2,
            memory_mb: 16,
            parallelism: 1,
        };
        let mk = derive_master_key("argon2-secret-pass", "user@vault.test", &kdf)
            .expect("argon2id derivation");
        let stretched = stretch_master_key(&mk).unwrap();
        let ct = encrypt_string("hello bitwarden argon2id", &stretched).unwrap();
        assert_eq!(
            decrypt_string(&ct, &stretched).unwrap(),
            "hello bitwarden argon2id"
        );
    }

    #[test]
    fn test_type0_downgrade_rejected_when_key_has_mac() {
        let mut raw = [7u8; 64];
        let key = SymmetricKey::from_raw_bytes(&raw).unwrap();
        raw.zeroize();
        let ct = encrypt_string("secret", &key).unwrap();
        // Strip the MAC and relabel as type 0: must not bypass HMAC verification
        let body = ct.strip_prefix("2.").unwrap();
        let (iv_ct, _mac) = body.rsplit_once('|').unwrap();
        let downgraded = format!("0.{iv_ct}");
        assert!(matches!(
            decrypt_string(&downgraded, &key),
            Err(CryptoError::KeyTypeMismatch)
        ));

        // A legacy 32-byte key without MAC still decrypts genuine type 0 ciphertext
        let legacy = SymmetricKey::from_raw_bytes(&[9u8; 32]).unwrap();
        let iv = [1u8; 16];
        let enc = Aes256CbcEnc::new_from_slices(&legacy.enc_key, &iv).unwrap();
        let ct0 = enc.encrypt_padded_vec_mut::<Pkcs7>(b"legacy");
        let type0 = format!("0.{}|{}", B64.encode(iv), B64.encode(ct0));
        assert_eq!(decrypt_string(&type0, &legacy).unwrap(), "legacy");
    }

    #[test]
    fn test_kdf_params_outside_official_ranges_rejected() {
        let rejected = [
            KdfParams::Pbkdf2Sha256 { iterations: 1 },
            KdfParams::Pbkdf2Sha256 { iterations: 4_999 },
            KdfParams::Pbkdf2Sha256 {
                iterations: 2_000_001,
            },
            KdfParams::Argon2id {
                iterations: 1,
                memory_mb: 64,
                parallelism: 4,
            },
            KdfParams::Argon2id {
                iterations: 11,
                memory_mb: 64,
                parallelism: 4,
            },
            KdfParams::Argon2id {
                iterations: 3,
                memory_mb: 15,
                parallelism: 4,
            },
            KdfParams::Argon2id {
                iterations: 3,
                memory_mb: 1025,
                parallelism: 4,
            },
            KdfParams::Argon2id {
                iterations: 3,
                memory_mb: 64,
                parallelism: 0,
            },
            KdfParams::Argon2id {
                iterations: 3,
                memory_mb: 64,
                parallelism: 17,
            },
        ];
        for kdf in &rejected {
            assert!(
                matches!(
                    derive_master_key("pw", "a@b.c", kdf),
                    Err(CryptoError::InvalidKdfParams(_))
                ),
                "{kdf:?} should be rejected"
            );
        }
        assert!(KdfParams::Pbkdf2Sha256 {
            iterations: 600_000
        }
        .validate()
        .is_ok());
        assert!(KdfParams::Argon2id {
            iterations: 3,
            memory_mb: 64,
            parallelism: 4
        }
        .validate()
        .is_ok());
    }
}
