use crate::crypto::{
    decrypt_string, decrypt_user_symmetric_key, derive_master_key, derive_master_password_hash,
    encrypt_string, stretch_master_key, KdfParams, SymmetricKey,
};
use crate::dedup::VaultSession;
use crate::export::write_bitwarden_export_file;
use crate::models::{
    CustomField, FolderRecord, ImportSource, LoginUri, NonLoginItem, PasskeyCredential,
    PasswordHistoryEntry, SecretString, SourceKind, VaultLoginItem,
};
use crate::normalize::{normalize_site, normalize_totp_secret, normalize_username};
use crate::parsers::ParsedVaultFile;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFactorProviderDto {
    pub code: u8,
    pub label: String,
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashedCipherDto {
    pub server_id: String,
    pub name: String,
    pub username: String,
    pub passkey_count: usize,
    pub has_password: bool,
    pub has_totp: bool,
    pub deleted_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncConnectionStatusDto {
    pub connected: bool,
    pub server_url: String,
    pub email: String,
    pub last_synced_at: Option<String>,
    pub pulled_login_count: usize,
    pub org_skipped_count: usize,
    pub trashed_items: Vec<TrashedCipherDto>,
    pub missing_uri_checksum_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreTrashResultDto {
    pub restored_count: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponseDto {
    pub status: String, // "authenticated" | "two_factor_required"
    pub two_factor_providers: Vec<TwoFactorProviderDto>,
    pub connection: SyncConnectionStatusDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncDiffItemDto {
    pub local_id: Option<String>,
    pub server_id: Option<String>,
    pub name: String,
    pub site_display: String,
    pub username: String,
    pub changes: Vec<String>,
    pub before_summary: Option<String>,
    pub after_summary: Option<String>,
    pub data_loss_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncDiffPlanDto {
    pub server_url: String,
    pub email: String,
    pub folders_to_create: Vec<String>,
    pub creates: Vec<SyncDiffItemDto>,
    pub updates: Vec<SyncDiffItemDto>,
    pub trashes: Vec<SyncDiffItemDto>,
    pub unchanged_count: usize,
    pub org_skipped_count: usize,
    pub has_changes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncWritebackResultDto {
    pub backup_path: String,
    pub folders_created: usize,
    pub created_count: usize,
    pub updated_count: usize,
    pub trashed_count: usize,
    pub errors: Vec<String>,
}

fn sha256_opt(val: Option<&str>) -> Option<[u8; 32]> {
    let s = val.filter(|v| !v.is_empty())?;
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    Some(hasher.finalize().into())
}

fn sha256_custom_fields(fields: &[CustomField]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for f in fields {
        hasher.update(f.name.as_deref().unwrap_or("").as_bytes());
        hasher.update([0u8]);
        hasher.update(f.value.as_ref().map(|v| v.as_str()).unwrap_or("").as_bytes());
        hasher.update([0u8, f.field_type]);
    }
    hasher.finalize().into()
}

/// Canonical digest-only fingerprint of a personal login item used to detect exact changes vs
/// server baseline without holding duplicate plaintext passwords, TOTP secrets, or notes in RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherFingerprint {
    pub name: String,
    pub username: String,
    pub password_digest: Option<[u8; 32]>,
    pub totp_digest: Option<[u8; 32]>,
    pub notes_digest: Option<[u8; 32]>,
    pub folder_name: Option<String>,
    pub favorite: bool,
    pub uris: Vec<String>,
    pub passkey_ids: BTreeSet<String>,
    pub custom_fields_digest: [u8; 32],
    pub custom_field_count: usize,
    pub password_history_len: usize,
}

impl CipherFingerprint {
    pub fn from_login(item: &VaultLoginItem) -> Self {
        Self {
            name: item.name.clone(),
            username: item.username.clone(),
            password_digest: sha256_opt(Some(item.password.as_str())),
            totp_digest: sha256_opt(item.totp.as_ref().map(|t| t.as_str())),
            notes_digest: sha256_opt(item.notes.as_ref().map(|n| n.as_str())),
            folder_name: item.folder_name.clone(),
            favorite: item.favorite,
            uris: item.uris.iter().map(|u| u.uri.clone()).collect(),
            passkey_ids: item
                .fido2_credentials
                .iter()
                .map(|c| c.credential_id.clone())
                .collect(),
            custom_fields_digest: sha256_custom_fields(&item.fields),
            custom_field_count: item.fields.len(),
            password_history_len: item.password_history.len(),
        }
    }

    pub fn summary_line(&self) -> String {
        format!(
            "登录名: {} | 密码: {} | Passkey: {} | TOTP: {} | URL: {} | 备注: {} | 自定义字段: {}",
            if self.username.is_empty() {
                "无"
            } else {
                &self.username
            },
            if self.password_digest.is_some() {
                "有"
            } else {
                "无"
            },
            self.passkey_ids.len(),
            if self.totp_digest.is_some() { "有" } else { "无" },
            self.uris.len(),
            if self.notes_digest.is_some() { "有" } else { "无" },
            self.custom_field_count,
        )
    }

    pub fn loss_warning(&self, updated: &Self) -> Option<String> {
        let mut lost = Vec::new();
        if updated.passkey_ids.len() < self.passkey_ids.len() {
            lost.push(format!(
                "Passkey 减少 ({} → {})",
                self.passkey_ids.len(),
                updated.passkey_ids.len()
            ));
        }
        if !self.username.is_empty() && updated.username.is_empty() {
            lost.push("登录名变为空".to_string());
        }
        if self.password_digest.is_some() && updated.password_digest.is_none() {
            lost.push("密码变为空".to_string());
        }
        if self.totp_digest.is_some() && updated.totp_digest.is_none() {
            lost.push("TOTP 2FA 丢失".to_string());
        }
        if lost.is_empty() {
            None
        } else {
            Some(lost.join("；"))
        }
    }

    pub fn describe_diff(&self, updated: &Self) -> Vec<String> {
        let mut diffs = Vec::new();
        if self.name != updated.name {
            diffs.push("修改名称".to_string());
        }
        if self.username != updated.username {
            diffs.push("修改用户名".to_string());
        }
        if self.password_digest != updated.password_digest {
            diffs.push("更新密码".to_string());
        }
        if self.totp_digest != updated.totp_digest {
            if self.totp_digest.is_none() && updated.totp_digest.is_some() {
                diffs.push("补充 TOTP 2FA".to_string());
            } else {
                diffs.push("更新 TOTP 2FA".to_string());
            }
        }
        if self.notes_digest != updated.notes_digest {
            diffs.push("合并/更新备注".to_string());
        }
        if self.folder_name != updated.folder_name {
            diffs.push(format!(
                "文件夹 → {}",
                updated.folder_name.as_deref().unwrap_or("无")
            ));
        }
        if self.favorite != updated.favorite {
            diffs.push("更新收藏状态".to_string());
        }
        if self.uris != updated.uris {
            if updated.uris.len() > self.uris.len() {
                diffs.push(format!("新增 {} 个 URI", updated.uris.len() - self.uris.len()));
            } else {
                diffs.push("更新 URI 列表".to_string());
            }
        }
        if self.passkey_ids != updated.passkey_ids {
            diffs.push(format!("同步 Passkey（共 {} 个）", updated.passkey_ids.len()));
        }
        if self.custom_fields_digest != updated.custom_fields_digest {
            diffs.push("更新自定义字段".to_string());
        }
        if updated.password_history_len > self.password_history_len {
            diffs.push(format!(
                "归档 {} 条历史密码",
                updated.password_history_len - self.password_history_len
            ));
        }
        diffs
    }
}

#[derive(Clone)]
pub struct ServerCipherBaseline {
    pub server_id: String,
    pub name: String,
    pub site_display: String,
    pub username: String,
    pub revision_date: Option<String>,
    pub fingerprint: CipherFingerprint,
    pub missing_uri_checksum: bool,
}

/// Active Bitwarden/Vaultwarden connection held strictly in Rust backend memory.
pub struct BitwardenConnection {
    pub server_url: String,
    pub email: String,
    pub user_id: Option<String>,
    pub device_id: String,
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub sym_key: SymmetricKey,
    pub last_synced_at: Option<String>,
    pub source_id: Option<String>,
    pub server_folders_by_name: HashMap<String, String>,
    pub baseline_ciphers: HashMap<String, ServerCipherBaseline>,
    pub pre_sync_folders: Vec<FolderRecord>,
    pub pre_sync_logins: Vec<VaultLoginItem>,
    pub pre_sync_non_logins: Vec<NonLoginItem>,
    pub org_skipped_count: usize,
    pub trashed_items: Vec<TrashedCipherDto>,
}

impl BitwardenConnection {
    pub fn status_dto(&self) -> SyncConnectionStatusDto {
        let missing_uri_checksum_count = self
            .baseline_ciphers
            .values()
            .filter(|b| b.missing_uri_checksum)
            .count();
        SyncConnectionStatusDto {
            connected: true,
            server_url: self.server_url.clone(),
            email: self.email.clone(),
            last_synced_at: self.last_synced_at.clone(),
            pulled_login_count: self.baseline_ciphers.len(),
            org_skipped_count: self.org_skipped_count,
            trashed_items: self.trashed_items.clone(),
            missing_uri_checksum_count,
        }
    }
}

pub fn disconnected_status() -> SyncConnectionStatusDto {
    SyncConnectionStatusDto {
        connected: false,
        server_url: String::new(),
        email: String::new(),
        last_synced_at: None,
        pulled_login_count: 0,
        org_skipped_count: 0,
        trashed_items: Vec::new(),
        missing_uri_checksum_count: 0,
    }
}

pub fn normalize_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("请输入 Bitwarden / Vaultwarden 服务器地址".to_string());
    }
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        return Err("服务器地址必须以 https:// 或 http:// 开头".to_string());
    }
    url::Url::parse(trimmed).map_err(|e| format!("服务器地址格式无效: {e}"))?;
    Ok(trimmed.to_string())
}

fn build_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent("VaultMerge/0.1.0")
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))
}

fn device_type_code() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "2"
    }
    #[cfg(target_os = "windows")]
    {
        "6"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "8"
    }
}

fn get_json_ci<'a>(obj: &'a Map<String, Value>, lower_key: &str) -> Option<&'a Value> {
    obj.get(lower_key).or_else(|| {
        obj.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(lower_key))
            .map(|(_, v)| v)
    })
}

pub enum LoginAttemptOutcome {
    Authenticated(Box<BitwardenConnection>),
    TwoFactorRequired {
        server_url: String,
        email: String,
        providers: Vec<TwoFactorProviderDto>,
    },
}

/// Performs Bitwarden `/identity/accounts/prelogin` + `/identity/connect/token` authentication,
/// deriving keys locally and zeroizing the master password immediately after derivation.
pub async fn authenticate(
    server_url_raw: &str,
    email_raw: &str,
    mut master_password: String,
    two_factor_provider: Option<u8>,
    mut two_factor_token: Option<String>,
) -> Result<LoginAttemptOutcome, String> {
    let server_url = normalize_server_url(server_url_raw)?;
    let email = email_raw.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        master_password.zeroize();
        return Err("请输入有效的账号邮箱".to_string());
    }
    if master_password.is_empty() {
        return Err("请输入主密码".to_string());
    }

    let client = build_http_client()?;

    // 1. Prelogin: fetch KDF parameters
    let prelogin_url = format!("{server_url}/identity/accounts/prelogin");
    let pre_resp = client
        .post(&prelogin_url)
        .json(&serde_json::json!({ "email": email }))
        .send()
        .await
        .map_err(|e| {
            master_password.zeroize();
            format!("连接服务器 prelogin 接口失败: {e}")
        })?;

    if !pre_resp.status().is_success() {
        let status = pre_resp.status();
        let body = pre_resp.text().await.unwrap_or_default();
        master_password.zeroize();
        return Err(format!("Prelogin 请求失败 (HTTP {status}): {body}"));
    }

    let pre_json: Value = pre_resp.json().await.map_err(|e| {
        master_password.zeroize();
        format!("解析 prelogin 响应失败: {e}")
    })?;
    let pre_obj = pre_json.as_object().ok_or_else(|| {
        master_password.zeroize();
        "Prelogin 响应格式无效".to_string()
    })?;

    let kdf_type = get_json_ci(pre_obj, "kdf")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let kdf_iterations = get_json_ci(pre_obj, "kdfiterations")
        .and_then(Value::as_u64)
        .unwrap_or(600_000) as u32;
    let kdf_memory = get_json_ci(pre_obj, "kdfmemory")
        .and_then(Value::as_u64)
        .unwrap_or(64) as u32;
    let kdf_parallelism = get_json_ci(pre_obj, "kdfparallelism")
        .and_then(Value::as_u64)
        .unwrap_or(4) as u32;

    let kdf_params = match kdf_type {
        0 => KdfParams::Pbkdf2Sha256 {
            iterations: kdf_iterations,
        },
        1 => KdfParams::Argon2id {
            iterations: kdf_iterations,
            memory_mb: kdf_memory,
            parallelism: kdf_parallelism,
        },
        other => {
            master_password.zeroize();
            return Err(format!("不支持的 KDF 类型: {other}"));
        }
    };

    // 2. Derive Master Key, Master Password Hash, and Stretched Master Key locally
    let master_key = derive_master_key(&master_password, &email, &kdf_params).map_err(|e| {
        master_password.zeroize();
        format!("主密钥派生失败: {e}")
    })?;
    let mut password_hash = derive_master_password_hash(&master_key, &master_password);
    // Wipe master password from memory immediately — never retained!
    master_password.zeroize();

    let stretched = stretch_master_key(&master_key).map_err(|e| {
        password_hash.zeroize();
        format!("主密钥扩展失败: {e}")
    })?;
    drop(master_key);

    // 3. Token exchange
    let device_id = Uuid::new_v4().to_string();
    let mut form: Vec<(&str, String)> = vec![
        ("grant_type", "password".to_string()),
        ("username", email.clone()),
        ("password", password_hash.clone()),
        ("scope", "api offline_access".to_string()),
        ("client_id", "desktop".to_string()),
        ("deviceType", device_type_code().to_string()),
        ("deviceIdentifier", device_id.clone()),
        ("deviceName", "VaultMerge".to_string()),
    ];

    if let (Some(provider), Some(mut token)) = (two_factor_provider, two_factor_token.take()) {
        let trimmed_code = token.trim().to_string();
        token.zeroize();
        if !trimmed_code.is_empty() {
            form.push(("twoFactorProvider", provider.to_string()));
            form.push(("twoFactorToken", trimmed_code));
            form.push(("twoFactorRemember", "0".to_string()));
        }
    }

    let auth_email_header = URL_SAFE_NO_PAD.encode(email.as_bytes());
    let token_url = format!("{server_url}/identity/connect/token");
    let token_resp = client
        .post(&token_url)
        .header("Auth-Email", auth_email_header)
        .header("Bitwarden-Client-Name", "desktop")
        .header("Bitwarden-Client-Version", "2025.1.0")
        .header("Device-Type", device_type_code())
        .form(&form)
        .send()
        .await;

    password_hash.zeroize();

    let token_resp = token_resp.map_err(|e| format!("登录请求发送失败: {e}"))?;
    let status = token_resp.status();
    let resp_text = token_resp.text().await.unwrap_or_default();
    let resp_json: Value = serde_json::from_str(&resp_text).unwrap_or(Value::Null);

    if !status.is_success() {
        if let Some(obj) = resp_json.as_object() {
            // Detect 2FA challenge
            if let Some(providers_val) = get_json_ci(obj, "twofactorproviders")
                .or_else(|| get_json_ci(obj, "twofactorproviders2"))
            {
                let providers = parse_two_factor_providers(providers_val);
                if !providers.is_empty() {
                    return Ok(LoginAttemptOutcome::TwoFactorRequired {
                        server_url,
                        email,
                        providers,
                    });
                }
            }

            let err_desc = get_json_ci(obj, "error_description")
                .and_then(Value::as_str)
                .or_else(|| {
                    get_json_ci(obj, "errormodel")
                        .and_then(Value::as_object)
                        .and_then(|em| get_json_ci(em, "message"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("用户名、主密码或两步验证码错误");
            return Err(format!("登录失败: {err_desc}"));
        }
        return Err(format!("登录失败 (HTTP {status}): {resp_text}"));
    }

    let obj = resp_json
        .as_object()
        .ok_or_else(|| "登录成功但响应 JSON 格式异常".to_string())?;

    let access_token = get_json_ci(obj, "access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "响应缺少 access_token".to_string())?;
    let refresh_token = get_json_ci(obj, "refresh_token")
        .and_then(Value::as_str)
        .map(SecretString::from);
    let protected_key = get_json_ci(obj, "key")
        .and_then(Value::as_str)
        .ok_or_else(|| "响应缺少加密对称密钥 Key".to_string())?;

    let sym_key = decrypt_user_symmetric_key(protected_key, &stretched)
        .map_err(|e| format!("解密用户对称密钥失败: {e}"))?;

    let user_id = extract_jwt_sub(access_token);

    Ok(LoginAttemptOutcome::Authenticated(Box::new(BitwardenConnection {
        server_url,
        email,
        user_id,
        device_id,
        access_token: SecretString::from(access_token),
        refresh_token,
        sym_key,
        last_synced_at: None,
        source_id: None,
        server_folders_by_name: HashMap::new(),
        baseline_ciphers: HashMap::new(),
        pre_sync_folders: Vec::new(),
        pre_sync_logins: Vec::new(),
        pre_sync_non_logins: Vec::new(),
        org_skipped_count: 0,
        trashed_items: Vec::new(),
    })))
}

fn extract_jwt_claim_str(jwt: &str, key: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.as_object()
        .and_then(|o| get_json_ci(o, key))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

fn extract_jwt_sub(jwt: &str) -> Option<String> {
    extract_jwt_claim_str(jwt, "sub")
}

fn extract_jwt_exp(jwt: &str) -> Option<i64> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.as_object()
        .and_then(|o| get_json_ci(o, "exp"))
        .and_then(Value::as_i64)
}

/// Automatically refreshes `conn.access_token` via `refresh_token` if the JWT expires within 120s.
async fn ensure_fresh_access_token(
    conn: &mut BitwardenConnection,
    client: &Client,
) -> Result<(), String> {
    let now = Utc::now().timestamp();
    let needs_refresh = extract_jwt_exp(conn.access_token.as_str())
        .is_some_and(|exp| exp <= now + 120);
    if !needs_refresh {
        return Ok(());
    }

    let Some(rt) = conn
        .refresh_token
        .as_ref()
        .filter(|t| !t.is_empty())
    else {
        return Ok(());
    };

    let form = [
        ("grant_type", "refresh_token"),
        ("client_id", "desktop"),
        ("refresh_token", rt.as_str()),
    ];
    let token_url = format!("{}/identity/connect/token", conn.server_url);
    let resp = client
        .post(&token_url)
        .header("Bitwarden-Client-Name", "desktop")
        .header("Bitwarden-Client-Version", "2025.1.0")
        .header("Device-Type", device_type_code())
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("刷新登录令牌网络失败: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "云端登录会话已过期（HTTP {}），请点击「断开并擦除密钥」后重新登录",
            resp.status()
        ));
    }

    let resp_json: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析刷新令牌响应失败: {e}"))?;
    let Some(obj) = resp_json.as_object() else {
        return Err("刷新令牌响应格式异常".to_string());
    };
    if let Some(new_access) = get_json_ci(obj, "access_token").and_then(Value::as_str) {
        conn.access_token = SecretString::from(new_access);
        if conn.user_id.is_none() {
            conn.user_id = extract_jwt_sub(new_access);
        }
    }
    if let Some(new_refresh) = get_json_ci(obj, "refresh_token").and_then(Value::as_str) {
        conn.refresh_token = Some(SecretString::from(new_refresh));
    }
    Ok(())
}

fn parse_two_factor_providers(val: &Value) -> Vec<TwoFactorProviderDto> {
    let mut codes: Vec<u8> = Vec::new();
    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Ok(c) = s.parse::<u8>() {
                        codes.push(c);
                    }
                } else if let Some(n) = item.as_u64() {
                    codes.push(n as u8);
                }
            }
        }
        Value::Object(map) => {
            for k in map.keys() {
                if let Ok(c) = k.parse::<u8>() {
                    codes.push(c);
                }
            }
        }
        _ => {}
    }

    codes.sort_unstable();
    codes.dedup();
    codes
        .into_iter()
        .map(|code| match code {
            0 => TwoFactorProviderDto {
                code,
                label: "身份验证器 App (TOTP 6位动态码)".to_string(),
                supported: true,
            },
            1 => TwoFactorProviderDto {
                code,
                label: "邮箱验证码 (Email)".to_string(),
                supported: true,
            },
            3 => TwoFactorProviderDto {
                code,
                label: "YubiKey OTP".to_string(),
                supported: true,
            },
            7 => TwoFactorProviderDto {
                code,
                label: "WebAuthn / Passkey（当前客户端请改用验证器/邮箱）".to_string(),
                supported: false,
            },
            other => TwoFactorProviderDto {
                code: other,
                label: format!("两步验证方式 #{other}"),
                supported: true,
            },
        })
        .collect()
}

/// Pulls `/api/sync`, decrypts personal folders & ciphers locally, updates baseline,
/// and returns a `ParsedVaultFile` ready to load into `VaultSession` as the primary source.
pub async fn pull_sync(conn: &mut BitwardenConnection) -> Result<ParsedVaultFile, String> {
    let client = build_http_client()?;
    ensure_fresh_access_token(conn, &client).await?;
    let sync_url = format!("{}/api/sync", conn.server_url);

    let resp = client
        .get(&sync_url)
        .bearer_auth(conn.access_token.as_str())
        .send()
        .await
        .map_err(|e| format!("拉取 /api/sync 失败: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("拉取密码库失败 (HTTP {status}): {body}"));
    }

    let root: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 /api/sync 响应失败: {e}"))?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| "/api/sync 响应根节点无效".to_string())?;

    let source_id = Uuid::new_v4().to_string();
    parse_sync_response_json(conn, root_obj, source_id)
}

/// Parses and decrypts a Bitwarden/Vaultwarden `/api/sync` JSON response body.
/// Supports both modern per-cipher individual keys (`cipher.key`) and legacy user-key ciphers.
pub fn parse_sync_response_json(
    conn: &mut BitwardenConnection,
    root_obj: &Map<String, Value>,
    source_id: String,
) -> Result<ParsedVaultFile, String> {
    // Capture authoritative user UUID from profile.id for Vaultwarden 1.37+ `encryptedFor`
    if let Some(profile_id) = get_json_ci(root_obj, "profile")
        .and_then(Value::as_object)
        .and_then(|p| get_json_ci(p, "id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        conn.user_id = Some(profile_id.to_string());
    }

    // 1. Decrypt folders (folders are always encrypted with the user's symmetric key)
    let mut folders = Vec::new();
    let mut folder_name_by_id: HashMap<String, String> = HashMap::new();
    let mut folder_id_by_name: HashMap<String, String> = HashMap::new();

    if let Some(folder_arr) = get_json_ci(root_obj, "folders").and_then(Value::as_array) {
        for f in folder_arr {
            let Some(f_obj) = f.as_object() else { continue };
            let Some(id) = get_json_ci(f_obj, "id").and_then(Value::as_str) else {
                continue;
            };
            let Some(enc_name) = get_json_ci(f_obj, "name").and_then(Value::as_str) else {
                continue;
            };
            let dec_name = decrypt_opt_field(Some(enc_name), &conn.sym_key, None)
                .map_err(|e| format!("解密文件夹 {id} 名称失败: {e}"))?
                .unwrap_or_else(|| "未命名文件夹".to_string());
            folder_name_by_id.insert(id.to_string(), dec_name.clone());
            folder_id_by_name.insert(dec_name.clone(), id.to_string());
            folders.push(FolderRecord {
                id: id.to_string(),
                name: dec_name,
                source_id: source_id.clone(),
            });
        }
    }

    // 2. Decrypt personal ciphers (collect trashed items separately for 1-click restore)
    let mut logins = Vec::new();
    let mut non_logins = Vec::new();
    let mut trashed_items: Vec<TrashedCipherDto> = Vec::new();
    let mut baseline_ciphers: HashMap<String, ServerCipherBaseline> = HashMap::new();
    let mut org_skipped_count = 0usize;
    let mut decrypt_error_count = 0usize;
    let mut first_decrypt_error: Option<String> = None;

    let mut record_err = |msg: String| {
        decrypt_error_count += 1;
        if first_decrypt_error.is_none() {
            first_decrypt_error = Some(msg);
        }
    };

    if let Some(ciphers_arr) = get_json_ci(root_obj, "ciphers").and_then(Value::as_array) {
        for raw_cipher in ciphers_arr {
            let Some(c_obj) = raw_cipher.as_object() else {
                continue;
            };

            // Organization ciphers use org-specific RSA-wrapped keys — keep untouched & skip safely
            if get_json_ci(c_obj, "organizationid")
                .and_then(Value::as_str)
                .is_some()
            {
                org_skipped_count += 1;
                continue;
            }

            // Collect trashed personal items so the user can restore them in 1 click
            if let Some(deleted_date) = get_json_ci(c_obj, "deleteddate").and_then(Value::as_str) {
                if let Some(tid) = get_json_ci(c_obj, "id").and_then(Value::as_str) {
                    let per_key = get_json_ci(c_obj, "key")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|ek| decrypt_user_symmetric_key(ek, &conn.sym_key).ok());
                    let ik = per_key.as_ref().unwrap_or(&conn.sym_key);
                    let fb = if per_key.is_some() {
                        Some(&conn.sym_key)
                    } else {
                        None
                    };
                    let t_name = decrypt_opt_field(
                        get_json_ci(c_obj, "name").and_then(Value::as_str),
                        ik,
                        fb,
                    )
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "未命名条目".to_string());
                    let l_obj = get_json_ci(c_obj, "login").and_then(Value::as_object);
                    let t_user = decrypt_opt_field(
                        l_obj
                            .and_then(|l| get_json_ci(l, "username"))
                            .and_then(Value::as_str),
                        ik,
                        fb,
                    )
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                    let t_has_pass = decrypt_opt_field(
                        l_obj
                            .and_then(|l| get_json_ci(l, "password"))
                            .and_then(Value::as_str),
                        ik,
                        fb,
                    )
                    .ok()
                    .flatten()
                    .is_some_and(|p| !p.is_empty());
                    let t_has_totp = decrypt_opt_field(
                        l_obj
                            .and_then(|l| get_json_ci(l, "totp"))
                            .and_then(Value::as_str),
                        ik,
                        fb,
                    )
                    .ok()
                    .flatten()
                    .is_some_and(|t| !t.trim().is_empty());
                    let t_pk = l_obj
                        .and_then(|l| get_json_ci(l, "fido2credentials"))
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    trashed_items.push(TrashedCipherDto {
                        server_id: tid.to_string(),
                        name: t_name,
                        username: t_user,
                        passkey_count: t_pk,
                        has_password: t_has_pass,
                        has_totp: t_has_totp,
                        deleted_date: deleted_date.to_string(),
                    });
                }
                continue;
            }

            let item_type = get_json_ci(c_obj, "type")
                .and_then(Value::as_u64)
                .unwrap_or(1) as u8;
            let server_id = get_json_ci(c_obj, "id")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string());

            // Unwrap modern per-cipher individual symmetric key (`cipher.key`) if present
            let per_cipher_key: Option<SymmetricKey> = match get_json_ci(c_obj, "key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(enc_cipher_key) => match decrypt_user_symmetric_key(enc_cipher_key, &conn.sym_key) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        record_err(format!("解密条目 {server_id} 的独立密钥 cipher.key 失败: {e}"));
                        continue;
                    }
                },
                None => None,
            };

            let item_key: &SymmetricKey = per_cipher_key.as_ref().unwrap_or(&conn.sym_key);
            let fallback_key: Option<&SymmetricKey> = if per_cipher_key.is_some() {
                Some(&conn.sym_key)
            } else {
                None
            };

            let folder_id = get_json_ci(c_obj, "folderid")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let folder_name = folder_id
                .as_ref()
                .and_then(|fid| folder_name_by_id.get(fid).cloned());

            let name = match decrypt_opt_field(
                get_json_ci(c_obj, "name").and_then(Value::as_str),
                item_key,
                fallback_key,
            ) {
                Ok(v) => v.unwrap_or_default(),
                Err(e) => {
                    record_err(format!("解密条目 {server_id} 名称失败: {e}"));
                    continue;
                }
            };

            let notes = decrypt_opt_field(
                get_json_ci(c_obj, "notes").and_then(Value::as_str),
                item_key,
                fallback_key,
            )
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
            let favorite = get_json_ci(c_obj, "favorite")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let reprompt = get_json_ci(c_obj, "reprompt")
                .and_then(Value::as_u64)
                .map(|v| v as u8);
            let creation_date = get_json_ci(c_obj, "creationdate")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let revision_date = get_json_ci(c_obj, "revisiondate")
                .and_then(Value::as_str)
                .map(ToString::to_string);

            if item_type != 1 {
                // Decrypt non-login fields with this cipher's key for clean local JSON backup/export
                let mut dec_raw = decrypt_non_login_json(c_obj, item_key, fallback_key);
                if let Some(o) = dec_raw.as_object_mut() {
                    o.remove("key");
                    o.insert("name".to_string(), Value::String(name.clone()));
                    if let Some(n) = &notes {
                        o.insert("notes".to_string(), Value::String(n.as_str().to_string()));
                    }
                }
                non_logins.push(NonLoginItem {
                    id: Uuid::new_v4().to_string(),
                    source_id: source_id.clone(),
                    item_type,
                    name,
                    folder_name,
                    raw: dec_raw,
                });
                continue;
            }

            // Decrypt custom fields
            let mut fields = Vec::new();
            if let Some(fields_arr) = get_json_ci(c_obj, "fields").and_then(Value::as_array) {
                for f in fields_arr {
                    if let Some(f_obj) = f.as_object() {
                        let fname = decrypt_opt_field(
                            get_json_ci(f_obj, "name").and_then(Value::as_str),
                            item_key,
                            fallback_key,
                        )
                        .ok()
                        .flatten();
                        let fval = decrypt_opt_field(
                            get_json_ci(f_obj, "value").and_then(Value::as_str),
                            item_key,
                            fallback_key,
                        )
                        .ok()
                        .flatten()
                        .map(SecretString::from);
                        let ftype = get_json_ci(f_obj, "type")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as u8;
                        let linked_id = get_json_ci(f_obj, "linkedid")
                            .and_then(Value::as_u64)
                            .map(|v| v as u32);
                        fields.push(CustomField {
                            name: fname,
                            value: fval,
                            field_type: ftype,
                            linked_id,
                            extra: Map::new(),
                        });
                    }
                }
            }

            // Decrypt password history
            let mut password_history = Vec::new();
            if let Some(hist_arr) = get_json_ci(c_obj, "passwordhistory").and_then(Value::as_array)
            {
                for h in hist_arr {
                    if let Some(h_obj) = h.as_object() {
                        if let (Some(date), Ok(Some(pwd))) = (
                            get_json_ci(h_obj, "lastuseddate").and_then(Value::as_str),
                            decrypt_opt_field(
                                get_json_ci(h_obj, "password").and_then(Value::as_str),
                                item_key,
                                fallback_key,
                            ),
                        ) {
                            password_history.push(PasswordHistoryEntry {
                                last_used_date: date.to_string(),
                                password: SecretString::from(pwd),
                            });
                        }
                    }
                }
            }

            // Decrypt login block
            let login_obj = get_json_ci(c_obj, "login").and_then(Value::as_object);
            let username = decrypt_opt_field(
                login_obj.and_then(|l| get_json_ci(l, "username")).and_then(Value::as_str),
                item_key,
                fallback_key,
            )
            .ok()
            .flatten()
            .unwrap_or_default();
            let password = SecretString::from(
                decrypt_opt_field(
                    login_obj.and_then(|l| get_json_ci(l, "password")).and_then(Value::as_str),
                    item_key,
                    fallback_key,
                )
                .ok()
                .flatten()
                .unwrap_or_default(),
            );
            let totp_plain = decrypt_opt_field(
                login_obj.and_then(|l| get_json_ci(l, "totp")).and_then(Value::as_str),
                item_key,
                fallback_key,
            )
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
            let normalized_totp_secret = totp_plain
                .as_deref()
                .and_then(normalize_totp_secret)
                .map(SecretString::from);

            let mut uris = Vec::new();
            let mut missing_uri_checksum = false;
            if let Some(uris_arr) = login_obj
                .and_then(|l| get_json_ci(l, "uris"))
                .and_then(Value::as_array)
            {
                for u in uris_arr {
                    if let Some(u_obj) = u.as_object() {
                        if let Ok(Some(dec_uri)) = decrypt_opt_field(
                            get_json_ci(u_obj, "uri").and_then(Value::as_str),
                            item_key,
                            fallback_key,
                        ) {
                            let trimmed_uri = dec_uri.trim();
                            if !trimmed_uri.is_empty() {
                                let has_checksum = get_json_ci(u_obj, "urichecksum")
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| !s.trim().is_empty());
                                if !has_checksum {
                                    missing_uri_checksum = true;
                                }
                                uris.push(LoginUri {
                                    uri: trimmed_uri.to_string(),
                                    match_type: get_json_ci(u_obj, "match").cloned(),
                                    extra: Map::new(),
                                });
                            }
                        }
                    }
                }
            }

            if uris.is_empty() {
                // Fallback for legacy single-URI login ciphers that only populate `login.uri`
                if let Ok(Some(dec_uri)) = decrypt_opt_field(
                    login_obj.and_then(|l| get_json_ci(l, "uri")).and_then(Value::as_str),
                    item_key,
                    fallback_key,
                ) {
                    let trimmed_uri = dec_uri.trim();
                    if !trimmed_uri.is_empty() {
                        missing_uri_checksum = true;
                        uris.push(LoginUri {
                            uri: trimmed_uri.to_string(),
                            match_type: None,
                            extra: Map::new(),
                        });
                    }
                }
            }

            let mut fido2_credentials = Vec::new();
            if let Some(fido_arr) = login_obj
                .and_then(|l| get_json_ci(l, "fido2credentials"))
                .and_then(Value::as_array)
            {
                for cred in fido_arr {
                    if let Some(cr_obj) = cred.as_object() {
                        let cred_id = decrypt_opt_field(
                            get_json_ci(cr_obj, "credentialid").and_then(Value::as_str),
                            item_key,
                            fallback_key,
                        )
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                        if cred_id.is_empty() {
                            continue;
                        }
                        fido2_credentials.push(PasskeyCredential {
                            credential_id: cred_id,
                            key_type: decrypt_opt_field(get_json_ci(cr_obj, "keytype").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            key_algorithm: decrypt_opt_field(get_json_ci(cr_obj, "keyalgorithm").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            key_curve: decrypt_opt_field(get_json_ci(cr_obj, "keycurve").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            key_value: decrypt_opt_field(get_json_ci(cr_obj, "keyvalue").and_then(Value::as_str), item_key, fallback_key).ok().flatten().map(SecretString::from),
                            rp_id: decrypt_opt_field(get_json_ci(cr_obj, "rpid").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            user_handle: decrypt_opt_field(get_json_ci(cr_obj, "userhandle").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            user_name: decrypt_opt_field(get_json_ci(cr_obj, "username").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            counter: decrypt_opt_field(get_json_ci(cr_obj, "counter").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            rp_name: decrypt_opt_field(get_json_ci(cr_obj, "rpname").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            user_display_name: decrypt_opt_field(get_json_ci(cr_obj, "userdisplayname").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            discoverable: decrypt_opt_field(get_json_ci(cr_obj, "discoverable").and_then(Value::as_str), item_key, fallback_key).ok().flatten(),
                            creation_date: get_json_ci(cr_obj, "creationdate").and_then(Value::as_str).map(ToString::to_string),
                            extra: Map::new(),
                        });
                    }
                }
            }

            let (site_key, site_display) = normalize_site(&uris, &name);
            let normalized_username = normalize_username(&username);

            let mut raw_login_extra = Map::new();
            if let Some(l_obj) = login_obj {
                if let Some(prd) = get_json_ci(l_obj, "passwordrevisiondate") {
                    if !prd.is_null() {
                        raw_login_extra.insert("passwordRevisionDate".to_string(), prd.clone());
                    }
                }
                if let Some(af) = get_json_ci(l_obj, "autofillonpageload") {
                    if !af.is_null() {
                        raw_login_extra.insert("autofillOnPageLoad".to_string(), af.clone());
                    }
                }
            }

            let item = VaultLoginItem {
                id: Uuid::new_v4().to_string(),
                original_id: Some(server_id.clone()),
                source_id: source_id.clone(),
                source_kind: SourceKind::BitwardenJson,
                is_from_primary: true,
                name: name.clone(),
                site_key,
                site_display: site_display.clone(),
                username: username.clone(),
                normalized_username,
                password,
                totp: totp_plain.map(SecretString::from),
                normalized_totp_secret,
                uris,
                notes,
                folder_id,
                folder_name,
                favorite,
                reprompt,
                organization_id: None,
                collection_ids: None,
                fields,
                fido2_credentials,
                password_history,
                creation_date,
                revision_date,
                raw_extra: Map::new(),
                raw_login_extra,
            };

            baseline_ciphers.insert(
                server_id.clone(),
                ServerCipherBaseline {
                    server_id,
                    name,
                    site_display,
                    username,
                    revision_date: item.revision_date.clone(),
                    fingerprint: CipherFingerprint::from_login(&item),
                    missing_uri_checksum,
                },
            );

            logins.push(item);
        }
    }

    if decrypt_error_count > 0 && logins.is_empty() && non_logins.is_empty() {
        return Err(format!(
            "拉取成功但有 {decrypt_error_count} 条记录解密失败（首个错误: {}）",
            first_decrypt_error.unwrap_or_else(|| "未知错误".to_string())
        ));
    }

    let now = Utc::now().to_rfc3339();
    let host_label = url::Url::parse(&conn.server_url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| conn.server_url.clone());

    conn.last_synced_at = Some(now.clone());
    conn.source_id = Some(source_id.clone());
    conn.server_folders_by_name = folder_id_by_name;
    conn.baseline_ciphers = baseline_ciphers;
    conn.pre_sync_folders = folders.clone();
    conn.pre_sync_logins = logins.clone();
    conn.pre_sync_non_logins = non_logins.clone();
    conn.org_skipped_count = org_skipped_count;
    trashed_items.sort_by(|a, b| b.deleted_date.cmp(&a.deleted_date));
    conn.trashed_items = trashed_items;

    let source = ImportSource {
        id: source_id,
        label: format!("云端直连 · {host_label} ({})", conn.email),
        file_name: host_label,
        kind: SourceKind::BitwardenJson,
        is_primary: true,
        imported_at: now,
        login_count: logins.len(),
        non_login_count: non_logins.len(),
    };

    Ok(ParsedVaultFile {
        source,
        folders,
        logins,
        non_logins,
    })
}

fn decrypt_opt_field(
    raw: Option<&str>,
    primary_key: &SymmetricKey,
    fallback_key: Option<&SymmetricKey>,
) -> Result<Option<String>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_empty() {
        return Ok(None);
    }
    if val.starts_with("2.") || val.starts_with("0.") {
        match decrypt_string(val, primary_key) {
            Ok(plain) => Ok(Some(plain)),
            Err(primary_err) => {
                if let Some(fb) = fallback_key {
                    if let Ok(plain) = decrypt_string(val, fb) {
                        return Ok(Some(plain));
                    }
                }
                Err(primary_err.to_string())
            }
        }
    } else {
        Ok(Some(val.to_string()))
    }
}

fn decrypt_non_login_json(
    c_obj: &Map<String, Value>,
    primary_key: &SymmetricKey,
    fallback_key: Option<&SymmetricKey>,
) -> Value {
    let mut out = Map::new();
    for (k, v) in c_obj {
        if k.eq_ignore_ascii_case("key") {
            continue;
        }
        match v {
            Value::String(s) if s.starts_with("2.") || s.starts_with("0.") => {
                let dec = decrypt_opt_field(Some(s), primary_key, fallback_key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| s.clone());
                out.insert(k.clone(), Value::String(dec));
            }
            Value::Object(nested) => {
                out.insert(
                    k.clone(),
                    decrypt_non_login_json(nested, primary_key, fallback_key),
                );
            }
            Value::Array(arr) => {
                let mapped: Vec<Value> = arr
                    .iter()
                    .map(|elem| match elem {
                        Value::Object(o) => decrypt_non_login_json(o, primary_key, fallback_key),
                        Value::String(s) if s.starts_with("2.") || s.starts_with("0.") => {
                            Value::String(
                                decrypt_opt_field(Some(s), primary_key, fallback_key)
                                    .ok()
                                    .flatten()
                                    .unwrap_or_else(|| s.clone()),
                            )
                        }
                        other => other.clone(),
                    })
                    .collect();
                out.insert(k.clone(), Value::Array(mapped));
            }
            other => {
                out.insert(k.clone(), other.clone());
            }
        }
    }
    Value::Object(out)
}

/// Computes an exact preview diff between the current deduplicated `VaultSession` and
/// the pulled personal server baseline (Creates / Updates / Soft-Deletes to Trash).
pub fn compute_sync_diff(conn: &BitwardenConnection, session: &VaultSession) -> SyncDiffPlanDto {
    let mut folders_to_create_set: BTreeSet<String> = BTreeSet::new();
    let mut creates = Vec::new();
    let mut updates = Vec::new();
    let mut seen_server_ids: HashSet<String> = HashSet::new();
    let mut unchanged_count = 0usize;

    for login in &session.logins {
        // Never touch organization items
        if login.organization_id.is_some() {
            continue;
        }

        if let Some(fname) = login
            .folder_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !conn.server_folders_by_name.contains_key(fname) {
                folders_to_create_set.insert(fname.to_string());
            }
        }

        if let Some(orig_id) = &login.original_id {
            if let Some(baseline) = conn.baseline_ciphers.get(orig_id) {
                seen_server_ids.insert(orig_id.clone());
                let current_fp = CipherFingerprint::from_login(login);
                if current_fp == baseline.fingerprint {
                    unchanged_count += 1;
                } else {
                    let changes = baseline.fingerprint.describe_diff(&current_fp);
                    let data_loss_warning = baseline.fingerprint.loss_warning(&current_fp);
                    updates.push(SyncDiffItemDto {
                        local_id: Some(login.id.clone()),
                        server_id: Some(orig_id.clone()),
                        name: login.name.clone(),
                        site_display: login.site_display.clone(),
                        username: login.username.clone(),
                        changes,
                        before_summary: Some(baseline.fingerprint.summary_line()),
                        after_summary: Some(current_fp.summary_line()),
                        data_loss_warning,
                    });
                }
                continue;
            }
        }

        let current_fp = CipherFingerprint::from_login(login);
        creates.push(SyncDiffItemDto {
            local_id: Some(login.id.clone()),
            server_id: None,
            name: login.name.clone(),
            site_display: login.site_display.clone(),
            username: login.username.clone(),
            changes: vec!["新增条目（来自外部导入）".to_string()],
            before_summary: None,
            after_summary: Some(current_fp.summary_line()),
            data_loss_warning: None,
        });
    }

    let mut trashes: Vec<SyncDiffItemDto> = conn
        .baseline_ciphers
        .values()
        .filter(|b| !seen_server_ids.contains(&b.server_id))
        .map(|b| {
            let warn = if !b.fingerprint.passkey_ids.is_empty() {
                Some(format!(
                    "此待移入回收站条目含 {} 个 Passkey，请确认主记录已保留该 Passkey",
                    b.fingerprint.passkey_ids.len()
                ))
            } else {
                None
            };
            SyncDiffItemDto {
                local_id: None,
                server_id: Some(b.server_id.clone()),
                name: b.name.clone(),
                site_display: b.site_display.clone(),
                username: b.username.clone(),
                changes: vec!["将移入服务器回收站（可恢复）".to_string()],
                before_summary: Some(b.fingerprint.summary_line()),
                after_summary: None,
                data_loss_warning: warn,
            }
        })
        .collect();

    creates.sort_by(|a, b| a.site_display.cmp(&b.site_display).then_with(|| a.username.cmp(&b.username)));
    updates.sort_by(|a, b| a.site_display.cmp(&b.site_display).then_with(|| a.username.cmp(&b.username)));
    trashes.sort_by(|a, b| a.site_display.cmp(&b.site_display).then_with(|| a.username.cmp(&b.username)));

    let folders_to_create: Vec<String> = folders_to_create_set.into_iter().collect();
    let has_changes = !folders_to_create.is_empty()
        || !creates.is_empty()
        || !updates.is_empty()
        || !trashes.is_empty();

    SyncDiffPlanDto {
        server_url: conn.server_url.clone(),
        email: conn.email.clone(),
        folders_to_create,
        creates,
        updates,
        trashes,
        unchanged_count,
        org_skipped_count: conn.org_skipped_count,
        has_changes,
    }
}

/// Restores trashed personal ciphers from Vaultwarden/Bitwarden Trash (`PUT /api/ciphers/{id}/restore`).
/// If `server_ids` is empty, restores ALL currently tracked trashed items.
pub async fn restore_trashed_ciphers(
    conn: &mut BitwardenConnection,
    server_ids: Vec<String>,
) -> Result<RestoreTrashResultDto, String> {
    let ids_to_restore: Vec<String> = if server_ids.is_empty() {
        conn.trashed_items
            .iter()
            .map(|t| t.server_id.clone())
            .collect()
    } else {
        server_ids
    };

    if ids_to_restore.is_empty() {
        return Err("服务器回收站中没有可恢复的条目".to_string());
    }

    let client = build_http_client()?;
    ensure_fresh_access_token(conn, &client).await?;
    let mut restored_count = 0usize;
    let mut errors = Vec::new();

    for sid in ids_to_restore {
        let url = format!("{}/api/ciphers/{sid}/restore", conn.server_url);
        match client
            .put(&url)
            .bearer_auth(conn.access_token.as_str())
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                restored_count += 1;
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                errors.push(format!("恢复条目 {sid} 失败 (HTTP {st}): {txt}"));
            }
            Err(e) => errors.push(format!("恢复条目 {sid} 网络失败: {e}")),
        }
    }

    Ok(RestoreTrashResultDto {
        restored_count,
        errors,
    })
}

/// Writes a mandatory 0600-permission pre-sync snapshot of the original pulled server vault
/// to disk before any server mutation is attempted.
pub fn write_presync_backup_snapshot(
    conn: &BitwardenConnection,
    backup_dir: &Path,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(backup_dir)
        .map_err(|e| format!("创建写前备份目录失败: {e}"))?;

    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let file_path = backup_dir.join(format!("vaultmerge-presync-backup-{ts}.json"));

    let mut backup_session = VaultSession::new();
    backup_session.folders = conn.pre_sync_folders.clone();
    backup_session.logins = conn.pre_sync_logins.clone();
    backup_session.non_logins = conn.pre_sync_non_logins.clone();

    write_bitwarden_export_file(&backup_session, &file_path)?;
    backup_session.clear();
    Ok(file_path)
}

/// Executes the confirmed sync writeback plan without holding the session mutex across `.await`:
/// 1. Writes a mandatory 0600 local pre-sync backup snapshot (aborts if backup fails).
/// 2. Creates missing folders (`POST /api/folders`).
/// 3. Creates new personal login ciphers (`POST /api/ciphers`).
/// 4. Updates modified personal login ciphers (`PUT /api/ciphers/{id}`).
/// 5. Soft-deletes merged redundant ciphers to Trash (`PUT /api/ciphers/{id}/delete`).
pub async fn execute_sync_writeback(
    conn: &mut BitwardenConnection,
    session_mutex: &std::sync::Mutex<VaultSession>,
    backup_dir: &Path,
) -> Result<SyncWritebackResultDto, String> {
    // Snapshot plan + needed login clones briefly under lock (never held across .await)
    let (plan, create_items, update_items) = {
        let guard = session_mutex
            .lock()
            .map_err(|_| "会话状态锁异常".to_string())?;
        let plan = compute_sync_diff(conn, &guard);
        if !plan.has_changes {
            return Err("当前没有需要回写到服务器的变更".to_string());
        }
        let mut create_items: HashMap<String, VaultLoginItem> = HashMap::new();
        for d in &plan.creates {
            if let Some(lid) = &d.local_id {
                if let Some(item) = guard.logins.iter().find(|l| &l.id == lid) {
                    create_items.insert(lid.clone(), item.clone());
                }
            }
        }
        let mut update_items: HashMap<String, VaultLoginItem> = HashMap::new();
        for d in &plan.updates {
            if let Some(lid) = &d.local_id {
                if let Some(item) = guard.logins.iter().find(|l| &l.id == lid) {
                    update_items.insert(lid.clone(), item.clone());
                }
            }
        }
        (plan, create_items, update_items)
    };

    // Step 1: Mandatory pre-sync backup snapshot on disk (0600 on Unix)
    let backup_path = write_presync_backup_snapshot(conn, backup_dir)?;

    let client = build_http_client()?;
    ensure_fresh_access_token(conn, &client).await?;
    let mut folders_created = 0usize;
    let mut created_count = 0usize;
    let mut updated_count = 0usize;
    let mut trashed_count = 0usize;
    let mut errors = Vec::new();
    let mut newly_assigned_ids: Vec<(String, String, Option<String>)> = Vec::new();
    let mut updated_folder_ids: Vec<(String, Option<String>)> = Vec::new();

    // Step 2: Create missing folders
    for folder_name in &plan.folders_to_create {
        let enc_name = match encrypt_string(folder_name, &conn.sym_key) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!("加密文件夹「{folder_name}」失败: {e}"));
                continue;
            }
        };
        let url = format!("{}/api/folders", conn.server_url);
        match client
            .post(&url)
            .bearer_auth(conn.access_token.as_str())
            .json(&serde_json::json!({ "name": enc_name }))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(fid) = val
                        .as_object()
                        .and_then(|o| get_json_ci(o, "id"))
                        .and_then(Value::as_str)
                    {
                        conn.server_folders_by_name
                            .insert(folder_name.clone(), fid.to_string());
                        folders_created += 1;
                    }
                }
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                errors.push(format!("创建文件夹「{folder_name}」失败 (HTTP {st}): {txt}"));
            }
            Err(e) => errors.push(format!("创建文件夹「{folder_name}」网络失败: {e}")),
        }
    }

    // Step 3: Create new login ciphers
    for diff_item in &plan.creates {
        let Some(local_id) = &diff_item.local_id else {
            continue;
        };
        let Some(item) = create_items.get(local_id) else {
            continue;
        };

        let folder_id = item
            .folder_name
            .as_deref()
            .and_then(|fname| conn.server_folders_by_name.get(fname).cloned());

        let payload = match build_encrypted_cipher_payload(
            item,
            folder_id.as_deref(),
            &conn.sym_key,
            conn.user_id.as_deref(),
            None,
            None,
        ) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("加密新增条目「{}」失败: {e}", diff_item.name));
                continue;
            }
        };

        let url = format!("{}/api/ciphers", conn.server_url);
        match client
            .post(&url)
            .bearer_auth(conn.access_token.as_str())
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let resp_val = resp.json::<Value>().await.ok();
                if let Some(val) = resp_val.as_ref() {
                    if !item.uris.is_empty() && !response_has_login_uris(val) {
                        errors.push(format!(
                            "警告：新增条目「{}」成功，但服务端返回的 login.uris 为空，请检查服务端兼容日志",
                            diff_item.name
                        ));
                    }
                    if let Some(new_id) = val
                        .as_object()
                        .and_then(|o| get_json_ci(o, "id"))
                        .and_then(Value::as_str)
                    {
                        let new_rev = val
                            .as_object()
                            .and_then(|o| get_json_ci(o, "revisiondate"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string);
                        conn.baseline_ciphers.insert(
                            new_id.to_string(),
                            ServerCipherBaseline {
                                server_id: new_id.to_string(),
                                name: item.name.clone(),
                                site_display: item.site_display.clone(),
                                username: item.username.clone(),
                                revision_date: new_rev,
                                fingerprint: CipherFingerprint::from_login(item),
                                missing_uri_checksum: false,
                            },
                        );
                        newly_assigned_ids.push((
                            local_id.clone(),
                            new_id.to_string(),
                            folder_id,
                        ));
                    }
                }
                created_count += 1;
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                errors.push(format!("新增条目「{}」失败 (HTTP {st}): {txt}", diff_item.name));
            }
            Err(e) => errors.push(format!("新增条目「{}」网络失败: {e}", diff_item.name)),
        }
    }

    // Step 4: Update modified login ciphers
    for diff_item in &plan.updates {
        let (Some(local_id), Some(server_id)) = (&diff_item.local_id, &diff_item.server_id) else {
            continue;
        };
        let Some(item) = update_items.get(local_id) else {
            continue;
        };

        let folder_id = item
            .folder_name
            .as_deref()
            .and_then(|fname| conn.server_folders_by_name.get(fname).cloned());
        let last_known_rev = conn
            .baseline_ciphers
            .get(server_id)
            .and_then(|b| b.revision_date.as_deref());

        let payload = match build_encrypted_cipher_payload(
            item,
            folder_id.as_deref(),
            &conn.sym_key,
            conn.user_id.as_deref(),
            Some(server_id.as_str()),
            last_known_rev,
        ) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("加密更新条目「{}」失败: {e}", diff_item.name));
                continue;
            }
        };

        let url = format!("{}/api/ciphers/{server_id}", conn.server_url);
        match client
            .put(&url)
            .bearer_auth(conn.access_token.as_str())
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let resp_val = resp.json::<Value>().await.ok();
                if let Some(val) = resp_val.as_ref() {
                    if !item.uris.is_empty() && !response_has_login_uris(val) {
                        errors.push(format!(
                            "警告：更新条目「{}」成功，但服务端返回的 login.uris 为空，请检查服务端兼容日志",
                            diff_item.name
                        ));
                    }
                }
                let new_rev = resp_val
                    .as_ref()
                    .and_then(|v| {
                        v.as_object()
                            .and_then(|o| get_json_ci(o, "revisiondate"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                    })
                    .or_else(|| last_known_rev.map(ToString::to_string));
                conn.baseline_ciphers.insert(
                    server_id.clone(),
                    ServerCipherBaseline {
                        server_id: server_id.clone(),
                        name: item.name.clone(),
                        site_display: item.site_display.clone(),
                        username: item.username.clone(),
                        revision_date: new_rev,
                        fingerprint: CipherFingerprint::from_login(item),
                        missing_uri_checksum: false,
                    },
                );
                updated_folder_ids.push((local_id.clone(), folder_id));
                updated_count += 1;
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                errors.push(format!("更新条目「{}」失败 (HTTP {st}): {txt}", diff_item.name));
            }
            Err(e) => errors.push(format!("更新条目「{}」网络失败: {e}", diff_item.name)),
        }
    }

    // Step 5: Soft-delete redundant ciphers -> Move to Trash (PUT /api/ciphers/{id}/delete)
    // Safety guard: if any create/update failed above, do NOT trash redundant copies so merged metadata is never orphaned.
    if !errors.is_empty() && !plan.trashes.is_empty() {
        errors.push(format!(
            "安全保护触发：因前面有写入失败，已自动跳过 {} 条移入回收站操作（避免合并后的附加信息丢失）",
            plan.trashes.len()
        ));
    } else {
        for diff_item in &plan.trashes {
            let Some(server_id) = &diff_item.server_id else {
                continue;
            };
            let url = format!("{}/api/ciphers/{server_id}/delete", conn.server_url);
            match client
                .put(&url)
                .bearer_auth(conn.access_token.as_str())
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    conn.baseline_ciphers.remove(server_id);
                    trashed_count += 1;
                }
                Ok(resp) => {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    errors.push(format!(
                        "移入回收站「{}」失败 (HTTP {st}): {txt}",
                        diff_item.name
                    ));
                }
                Err(e) => errors.push(format!("移入回收站「{}」网络失败: {e}", diff_item.name)),
            }
        }
    }

    // Stamp newly created server IDs back into VaultSession briefly under lock
    if let Ok(mut guard) = session_mutex.lock() {
        for (local_id, new_server_id, fid) in newly_assigned_ids {
            if let Some(item) = guard.logins.iter_mut().find(|l| l.id == local_id) {
                item.original_id = Some(new_server_id);
                item.folder_id = fid;
            }
        }
        for (local_id, fid) in updated_folder_ids {
            if let Some(item) = guard.logins.iter_mut().find(|l| l.id == local_id) {
                item.folder_id = fid;
            }
        }
    }

    conn.last_synced_at = Some(Utc::now().to_rfc3339());

    Ok(SyncWritebackResultDto {
        backup_path: backup_path.to_string_lossy().to_string(),
        folders_created,
        created_count,
        updated_count,
        trashed_count,
        errors,
    })
}

/// Batch-repairs all pulled personal login ciphers on the server whose `login.uris` lack
/// `uriChecksum` (so modern Bitwarden clients display every saved Website URI cleanly).
pub async fn repair_missing_uri_checksums(
    conn: &mut BitwardenConnection,
    session_mutex: &std::sync::Mutex<VaultSession>,
    backup_dir: &Path,
) -> Result<SyncWritebackResultDto, String> {
    let items_to_repair: Vec<(String, VaultLoginItem)> = {
        let guard = session_mutex
            .lock()
            .map_err(|_| "会话状态锁异常".to_string())?;
        let mut out = Vec::new();
        for login in &guard.logins {
            if login.organization_id.is_some() || login.uris.is_empty() {
                continue;
            }
            if let Some(sid) = &login.original_id {
                if conn
                    .baseline_ciphers
                    .get(sid)
                    .is_some_and(|b| b.missing_uri_checksum)
                {
                    out.push((sid.clone(), login.clone()));
                }
            }
        }
        out
    };

    if items_to_repair.is_empty() {
        return Err("当前云端没有缺少 uriChecksum 的登录条目".to_string());
    }

    let backup_path = write_presync_backup_snapshot(conn, backup_dir)?;
    let client = build_http_client()?;
    ensure_fresh_access_token(conn, &client).await?;
    let mut updated_count = 0usize;
    let mut errors = Vec::new();

    for (server_id, item) in &items_to_repair {
        let folder_id = item
            .folder_name
            .as_deref()
            .and_then(|fname| conn.server_folders_by_name.get(fname).cloned());
        let last_known_rev = conn
            .baseline_ciphers
            .get(server_id)
            .and_then(|b| b.revision_date.as_deref());

        let payload = match build_encrypted_cipher_payload(
            item,
            folder_id.as_deref(),
            &conn.sym_key,
            conn.user_id.as_deref(),
            Some(server_id.as_str()),
            last_known_rev,
        ) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("加密修复条目「{}」失败: {e}", item.name));
                continue;
            }
        };

        let url = format!("{}/api/ciphers/{server_id}", conn.server_url);
        match client
            .put(&url)
            .bearer_auth(conn.access_token.as_str())
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let resp_val = resp.json::<Value>().await.ok();
                if let Some(val) = resp_val.as_ref() {
                    if !response_has_login_uris(val) {
                        errors.push(format!(
                            "警告：修复「{}」后服务端返回的 login.uris 为空",
                            item.name
                        ));
                    }
                }
                let new_rev = resp_val
                    .as_ref()
                    .and_then(|v| {
                        v.as_object()
                            .and_then(|o| get_json_ci(o, "revisiondate"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                    })
                    .or_else(|| last_known_rev.map(ToString::to_string));

                conn.baseline_ciphers.insert(
                    server_id.clone(),
                    ServerCipherBaseline {
                        server_id: server_id.clone(),
                        name: item.name.clone(),
                        site_display: item.site_display.clone(),
                        username: item.username.clone(),
                        revision_date: new_rev,
                        fingerprint: CipherFingerprint::from_login(item),
                        missing_uri_checksum: false,
                    },
                );
                updated_count += 1;
            }
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                errors.push(format!("修复条目「{}」失败 (HTTP {st}): {txt}", item.name));
            }
            Err(e) => errors.push(format!("修复条目「{}」网络失败: {e}", item.name)),
        }
    }

    conn.last_synced_at = Some(Utc::now().to_rfc3339());

    Ok(SyncWritebackResultDto {
        backup_path: backup_path.to_string_lossy().to_string(),
        folders_created: 0,
        created_count: 0,
        updated_count,
        trashed_count: 0,
        errors,
    })
}

pub fn build_encrypted_cipher_payload(
    item: &VaultLoginItem,
    folder_id: Option<&str>,
    user_sym_key: &SymmetricKey,
    user_id: Option<&str>,
    server_id: Option<&str>,
    last_known_revision_date: Option<&str>,
) -> Result<Value, String> {
    // Generate a modern Bitwarden per-cipher individual key wrapped with the user symmetric key
    let (item_key, wrapped_item_key) =
        SymmetricKey::generate_wrapped(user_sym_key).map_err(|e| e.to_string())?;
    let key = &item_key;

    let enc_opt = |opt: Option<&str>| -> Result<Value, String> {
        match opt {
            Some(s) if !s.is_empty() => Ok(Value::String(
                encrypt_string(s, key).map_err(|e| e.to_string())?,
            )),
            _ => Ok(Value::Null),
        }
    };

    let enc_name = encrypt_string(&item.name, key).map_err(|e| e.to_string())?;
    let enc_notes = enc_opt(item.notes.as_ref().map(|n| n.as_str()))?;
    let enc_username = enc_opt(if item.username.is_empty() {
        None
    } else {
        Some(item.username.as_str())
    })?;
    let enc_password = enc_opt(if item.password.is_empty() {
        None
    } else {
        Some(item.password.as_str())
    })?;
    let enc_totp = enc_opt(item.totp.as_ref().map(|t| t.as_str()))?;

    let mut uris_json = Vec::with_capacity(item.uris.len());
    let mut first_enc_uri: Option<String> = None;
    for u in &item.uris {
        let trimmed = u.uri.trim();
        if trimmed.is_empty() {
            continue;
        }
        let enc_uri = encrypt_string(trimmed, key).map_err(|e| e.to_string())?;
        // Official Bitwarden client computes `uriChecksum = encrypt(base64(sha256(uri)), item_key)`
        // so modern Bitwarden Web/Desktop/Mobile clients & WASM SDK validate and render every URI.
        let uri_sha256_b64 = STANDARD.encode(Sha256::digest(trimmed.as_bytes()));
        let enc_uri_checksum = encrypt_string(&uri_sha256_b64, key).map_err(|e| e.to_string())?;
        if first_enc_uri.is_none() {
            first_enc_uri = Some(enc_uri.clone());
        }
        uris_json.push(serde_json::json!({
            "uri": enc_uri,
            "uriChecksum": enc_uri_checksum,
            "match": u.match_type.clone().unwrap_or(Value::Null),
        }));
    }

    let mut fields_json = Vec::with_capacity(item.fields.len());
    for f in &item.fields {
        fields_json.push(serde_json::json!({
            "name": enc_opt(f.name.as_deref())?,
            "value": enc_opt(f.value.as_ref().map(|v| v.as_str()))?,
            "type": f.field_type,
            "linkedId": f.linked_id,
        }));
    }

    let mut sorted_history: Vec<&PasswordHistoryEntry> = item.password_history.iter().collect();
    sorted_history.sort_by(|a, b| b.last_used_date.cmp(&a.last_used_date));
    let mut history_json = Vec::with_capacity(sorted_history.len());
    for h in sorted_history {
        history_json.push(serde_json::json!({
            "lastUsedDate": h.last_used_date,
            "password": encrypt_string(h.password.as_str(), key).map_err(|e| e.to_string())?,
        }));
    }

    let mut fido2_json = Vec::with_capacity(item.fido2_credentials.len());
    let fallback_creation = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    for c in &item.fido2_credentials {
        let mut obj = Map::new();
        obj.insert(
            "credentialId".to_string(),
            Value::String(encrypt_string(&c.credential_id, key).map_err(|e| e.to_string())?),
        );
        obj.insert("keyType".to_string(), enc_opt(c.key_type.as_deref())?);
        obj.insert(
            "keyAlgorithm".to_string(),
            enc_opt(c.key_algorithm.as_deref())?,
        );
        obj.insert("keyCurve".to_string(), enc_opt(c.key_curve.as_deref())?);
        obj.insert(
            "keyValue".to_string(),
            enc_opt(c.key_value.as_ref().map(|v| v.as_str()))?,
        );
        obj.insert("rpId".to_string(), enc_opt(c.rp_id.as_deref())?);
        obj.insert(
            "userHandle".to_string(),
            enc_opt(c.user_handle.as_deref())?,
        );
        obj.insert("userName".to_string(), enc_opt(c.user_name.as_deref())?);
        obj.insert("counter".to_string(), enc_opt(c.counter.as_deref())?);
        obj.insert("rpName".to_string(), enc_opt(c.rp_name.as_deref())?);
        obj.insert(
            "userDisplayName".to_string(),
            enc_opt(c.user_display_name.as_deref())?,
        );
        obj.insert(
            "discoverable".to_string(),
            enc_opt(c.discoverable.as_deref())?,
        );
        obj.insert(
            "creationDate".to_string(),
            Value::String(
                c.creation_date
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| fallback_creation.clone()),
            ),
        );
        fido2_json.push(Value::Object(obj));
    }

    let preserved_pwd_rev = item
        .raw_login_extra
        .get("passwordRevisionDate")
        .cloned()
        .unwrap_or(Value::Null);
    let preserved_autofill = item
        .raw_login_extra
        .get("autofillOnPageLoad")
        .cloned()
        .unwrap_or(Value::Null);

    let mut login_map = Map::new();
    login_map.insert(
        "uri".to_string(),
        first_enc_uri.map(Value::String).unwrap_or(Value::Null),
    );
    login_map.insert("uris".to_string(), Value::Array(uris_json));
    login_map.insert("username".to_string(), enc_username);
    login_map.insert("password".to_string(), enc_password);
    login_map.insert("passwordRevisionDate".to_string(), preserved_pwd_rev);
    login_map.insert("totp".to_string(), enc_totp);
    login_map.insert("autofillOnPageLoad".to_string(), preserved_autofill);
    // Always send `fido2Credentials` (including `[]`) so removing the last Passkey clears it on server
    login_map.insert("fido2Credentials".to_string(), Value::Array(fido2_json));

    let mut root = Map::new();
    if let Some(sid) = server_id {
        root.insert("id".to_string(), Value::String(sid.to_string()));
    }
    root.insert("type".to_string(), Value::Number(1.into()));
    root.insert("key".to_string(), Value::String(wrapped_item_key));
    if let Some(uid) = user_id {
        root.insert("encryptedFor".to_string(), Value::String(uid.to_string()));
    }
    if let Some(rev) = last_known_revision_date {
        root.insert(
            "lastKnownRevisionDate".to_string(),
            Value::String(rev.to_string()),
        );
    }
    root.insert("organizationId".to_string(), Value::Null);
    root.insert(
        "folderId".to_string(),
        folder_id
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
    );
    root.insert("name".to_string(), Value::String(enc_name));
    root.insert("notes".to_string(), enc_notes);
    root.insert("favorite".to_string(), Value::Bool(item.favorite));
    root.insert(
        "reprompt".to_string(),
        Value::Number(item.reprompt.unwrap_or(0).into()),
    );
    // Always send `fields` and `passwordHistory` (including `[]`) to match official Bitwarden schema
    root.insert("fields".to_string(), Value::Array(fields_json));
    root.insert("passwordHistory".to_string(), Value::Array(history_json));
    root.insert("login".to_string(), Value::Object(login_map));

    Ok(Value::Object(root))
}

fn response_has_login_uris(resp: &Value) -> bool {
    resp.as_object()
        .and_then(|o| get_json_ci(o, "login"))
        .and_then(Value::as_object)
        .and_then(|l| get_json_ci(l, "uris"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{derive_master_key, stretch_master_key};
    use crate::parsers::{parse_bitwarden_json_str, parse_csv_str};

    fn make_test_sym_key() -> SymmetricKey {
        let mk = derive_master_key(
            "test-master-password",
            "alice@example.com",
            &KdfParams::Pbkdf2Sha256 { iterations: 1000 },
        )
        .unwrap();
        stretch_master_key(&mk).unwrap()
    }

    #[test]
    fn test_sync_diff_plan_and_presync_backup_0600() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [{ "id": "f-dev", "name": "Dev" }],
            "items": [
                {
                    "id": "srv-1",
                    "folderId": "f-dev",
                    "type": 1,
                    "name": "GitHub",
                    "login": {
                        "uris": [{ "uri": "https://github.com" }],
                        "username": "alice",
                        "password": "StrongPassword!123"
                    }
                },
                {
                    "id": "srv-2",
                    "type": 1,
                    "name": "GitHub Duplicate",
                    "notes": "Merged note",
                    "login": {
                        "uris": [{ "uri": "https://www.github.com/login" }],
                        "username": "alice",
                        "password": "StrongPassword!123"
                    }
                }
            ]
        }"#;

        let parsed = parse_bitwarden_json_str(bw_json, "s-srv", "server", true).unwrap();
        let mut baseline = HashMap::new();
        for l in &parsed.logins {
            let sid = l.original_id.clone().unwrap();
            baseline.insert(
                sid.clone(),
                ServerCipherBaseline {
                    server_id: sid,
                    name: l.name.clone(),
                    site_display: l.site_display.clone(),
                    username: l.username.clone(),
                    revision_date: Some("2026-01-01T00:00:00.000Z".to_string()),
                    fingerprint: CipherFingerprint::from_login(l),
                    missing_uri_checksum: false,
                },
            );
        }

        let mut server_folders = HashMap::new();
        server_folders.insert("Dev".to_string(), "f-dev".to_string());

        let conn = BitwardenConnection {
            server_url: "https://vault.example.com".to_string(),
            email: "alice@example.com".to_string(),
            user_id: Some("user-uuid-1234".to_string()),
            device_id: "dev-1".to_string(),
            access_token: SecretString::from("token"),
            refresh_token: None,
            sym_key: make_test_sym_key(),
            last_synced_at: Some(Utc::now().to_rfc3339()),
            source_id: Some("s-srv".to_string()),
            server_folders_by_name: server_folders,
            baseline_ciphers: baseline,
            pre_sync_folders: parsed.folders.clone(),
            pre_sync_logins: parsed.logins.clone(),
            pre_sync_non_logins: vec![],
            org_skipped_count: 0,
            trashed_items: vec![],
        };

        let mut session = VaultSession::new();
        session.add_parsed_file(parsed);

        // Add 1 brand-new item from Apple CSV with a new folder tag
        let csv = "Title,URL,Username,Password,Notes,OTPAuth,Tags\n\
Linear,https://linear.app,alice,NewPass!456,,,Work\n";
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::OnePasswordCsv, "s-ext", "1p.csv", false).unwrap(),
        );

        // Auto-merge the 2 duplicate GitHub items (one updates with merged URI & note, one gets soft-deleted)
        let merged = session.auto_merge_all_exact_duplicates();
        assert_eq!(merged, 1);

        let plan = compute_sync_diff(&conn, &session);
        assert!(plan.has_changes);
        assert_eq!(plan.folders_to_create, vec!["Work".to_string()]);
        assert_eq!(plan.creates.len(), 1);
        assert_eq!(plan.updates.len(), 1);
        assert_eq!(plan.trashes.len(), 1);
        assert_eq!(plan.unchanged_count, 0);

        // Verify encrypted cipher payload encrypts with a per-cipher key + Vaultwarden 1.37+ fields
        let payload = build_encrypted_cipher_payload(
            &session.logins[0],
            Some("f-dev"),
            &conn.sym_key,
            conn.user_id.as_deref(),
            Some("srv-1"),
            Some("2026-01-01T00:00:00.000Z"),
        )
        .unwrap();
        assert_eq!(payload["encryptedFor"].as_str(), Some("user-uuid-1234"));
        assert_eq!(payload["id"].as_str(), Some("srv-1"));
        assert_eq!(
            payload["lastKnownRevisionDate"].as_str(),
            Some("2026-01-01T00:00:00.000Z")
        );
        let enc_cipher_key = payload["key"].as_str().unwrap();
        assert!(enc_cipher_key.starts_with("2."));
        let unwrapped_item_key = decrypt_user_symmetric_key(enc_cipher_key, &conn.sym_key).unwrap();
        let enc_name = payload["name"].as_str().unwrap();
        assert!(enc_name.starts_with("2."));
        assert_eq!(
            decrypt_string(enc_name, &unwrapped_item_key).unwrap(),
            session.logins[0].name
        );

        // Verify mandatory pre-sync backup writes a valid 0600 JSON snapshot
        let tmp_dir = std::env::temp_dir().join(format!("vaultmerge_presync_{}", Uuid::new_v4()));
        let backup_path = write_presync_backup_snapshot(&conn, &tmp_dir).unwrap();
        assert!(backup_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_pull_sync_per_cipher_key_and_legacy_cipher() {
        let user_key = make_test_sym_key();
        let (per_cipher_key, wrapped_key) = SymmetricKey::generate_wrapped(&user_key).unwrap();

        let sync_json = serde_json::json!({
            "profile": {
                "id": "profile-uuid-9999"
            },
            "folders": [{
                "id": "folder-1",
                "name": encrypt_string("Work", &user_key).unwrap()
            }],
            "ciphers": [
                {
                    "id": "modern-cipher-1",
                    "folderId": "folder-1",
                    "type": 1,
                    "key": wrapped_key,
                    "name": encrypt_string("GitHub", &per_cipher_key).unwrap(),
                    "notes": encrypt_string("Main account", &per_cipher_key).unwrap(),
                    "login": {
                        "username": encrypt_string("alice@github.com", &per_cipher_key).unwrap(),
                        "password": encrypt_string("PerCipherKey!Pass#2026", &per_cipher_key).unwrap(),
                        "totp": encrypt_string("JBSWY3DPEHPK3PXP", &per_cipher_key).unwrap(),
                        "uris": [{
                            "uri": encrypt_string("https://github.com/login", &per_cipher_key).unwrap(),
                            "match": null
                        }]
                    }
                },
                {
                    "id": "legacy-cipher-2",
                    "folderId": null,
                    "type": 1,
                    "key": null,
                    "name": encrypt_string("Legacy Site", &user_key).unwrap(),
                    "login": {
                        "username": encrypt_string("bob", &user_key).unwrap(),
                        "password": encrypt_string("LegacyPass!999", &user_key).unwrap(),
                        "uris": [{
                            "uri": encrypt_string("https://legacy.example.org", &user_key).unwrap(),
                            "match": null
                        }]
                    }
                }
            ]
        });

        let mut conn = BitwardenConnection {
            server_url: "https://vault.example.com".to_string(),
            email: "alice@example.com".to_string(),
            user_id: None,
            device_id: "dev-1".to_string(),
            access_token: SecretString::from("token"),
            refresh_token: None,
            sym_key: user_key,
            last_synced_at: None,
            source_id: None,
            server_folders_by_name: HashMap::new(),
            baseline_ciphers: HashMap::new(),
            pre_sync_folders: vec![],
            pre_sync_logins: vec![],
            pre_sync_non_logins: vec![],
            org_skipped_count: 0,
            trashed_items: vec![],
        };

        let parsed = parse_sync_response_json(
            &mut conn,
            sync_json.as_object().unwrap(),
            "src-test".to_string(),
        )
        .unwrap();

        assert_eq!(conn.user_id.as_deref(), Some("profile-uuid-9999"));
        assert_eq!(parsed.logins.len(), 2);
        let modern = parsed
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("modern-cipher-1"))
            .unwrap();
        assert_eq!(modern.name, "GitHub");
        assert_eq!(modern.site_display, "github.com");
        assert_eq!(modern.username, "alice@github.com");
        assert_eq!(modern.password.as_str(), "PerCipherKey!Pass#2026");
        assert_eq!(modern.folder_name.as_deref(), Some("Work"));
        assert!(modern.totp.is_some());

        let legacy = parsed
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("legacy-cipher-2"))
            .unwrap();
        assert_eq!(legacy.name, "Legacy Site");
        assert_eq!(legacy.site_display, "example.org");
        assert_eq!(legacy.username, "bob");
        assert_eq!(legacy.password.as_str(), "LegacyPass!999");
    }

    #[test]
    fn test_encrypted_cipher_payload_includes_valid_uri_checksum_and_legacy_uri() {
        let user_key = make_test_sym_key();
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [{
                "id": "gh-1",
                "type": 1,
                "name": "GitHub",
                "login": {
                    "uris": [{ "uri": "https://github.com/login" }],
                    "username": "alice@example.com",
                    "password": "StrongPassword!123",
                    "totp": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP"
                }
            }]
        }"#;
        let parsed = parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap();
        let item = &parsed.logins[0];

        let payload = build_encrypted_cipher_payload(
            item,
            None,
            &user_key,
            Some("user-1"),
            Some("gh-1"),
            None,
        )
        .unwrap();

        let wrapped_key = payload["key"].as_str().unwrap();
        let item_key = decrypt_user_symmetric_key(wrapped_key, &user_key).unwrap();

        // Both top-level `login.uri` and `login.uris[0]` must decrypt cleanly with valid uriChecksum
        let enc_top_uri = payload["login"]["uri"].as_str().unwrap();
        assert_eq!(
            decrypt_string(enc_top_uri, &item_key).unwrap(),
            "https://github.com/login"
        );

        let uris_arr = payload["login"]["uris"].as_array().unwrap();
        assert_eq!(uris_arr.len(), 1);
        assert_eq!(
            decrypt_string(uris_arr[0]["uri"].as_str().unwrap(), &item_key).unwrap(),
            "https://github.com/login"
        );
        let expected_b64 = STANDARD.encode(Sha256::digest(b"https://github.com/login"));
        assert_eq!(
            decrypt_string(uris_arr[0]["uriChecksum"].as_str().unwrap(), &item_key).unwrap(),
            expected_b64
        );
        assert!(uris_arr[0]["match"].is_null());
        assert!(response_has_login_uris(&payload));
        // Even when item has 0 Passkeys, `fido2Credentials` must be explicitly `[]` so deletions sync
        assert_eq!(payload["login"]["fido2Credentials"], serde_json::json!([]));
        assert_eq!(payload["passwordHistory"], serde_json::json!([]));
    }

    #[test]
    fn test_protocol_preserves_login_metadata_fido2_schema_and_jwt_exp() {
        let user_key = make_test_sym_key();
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [{
                "id": "ms-proto-1",
                "type": 1,
                "name": "Microsoft",
                "login": {
                    "uris": [{ "uri": "https://login.microsoft.com" }],
                    "username": "alice@example.com",
                    "password": "StrongPassword!123",
                    "passwordRevisionDate": "2025-10-01T08:00:00.000Z",
                    "autofillOnPageLoad": true,
                    "fido2Credentials": [{
                        "credentialId": "cred-abc-123",
                        "rpId": "login.microsoft.com",
                        "keyValue": "secret-pem"
                    }]
                }
            }]
        }"#;
        let parsed = parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap();
        let payload = build_encrypted_cipher_payload(
            &parsed.logins[0],
            None,
            &user_key,
            Some("user-1"),
            Some("ms-proto-1"),
            None,
        )
        .unwrap();

        // Preserved login metadata must NOT be wiped to null
        assert_eq!(
            payload["login"]["passwordRevisionDate"],
            serde_json::json!("2025-10-01T08:00:00.000Z")
        );
        assert_eq!(
            payload["login"]["autofillOnPageLoad"],
            serde_json::json!(true)
        );
        // FIDO2 credential must include explicit nullable keys + non-empty ISO creationDate fallback
        let fido = &payload["login"]["fido2Credentials"][0];
        assert!(fido["creationDate"].as_str().is_some_and(|s| s.ends_with('Z')));
        assert!(fido.as_object().unwrap().contains_key("userDisplayName"));
        assert!(fido["userDisplayName"].is_null());

        // JWT exp extraction helper works for standard Base64URL JWT payloads
        let header = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\"}");
        let claims = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"u-42\",\"exp\":1893456000}");
        let fake_jwt = format!("{header}.{claims}.sig");
        assert_eq!(extract_jwt_sub(&fake_jwt).as_deref(), Some("u-42"));
        assert_eq!(extract_jwt_exp(&fake_jwt), Some(1_893_456_000));
    }
}
