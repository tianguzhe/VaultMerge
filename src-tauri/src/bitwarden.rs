use crate::crypto::{
    decrypt_string, decrypt_user_symmetric_key, derive_master_key, derive_master_password_hash,
    encrypt_string, stretch_master_key, KdfParams, SymmetricKey,
};
use crate::dedup::VaultSession;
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
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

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
    pub pull_activity: Option<PullActivity>,
    pub org_skipped_count: usize,
    /// Personal ciphers left out of the last pull because a field failed to decrypt. They are
    /// excluded from the baseline, so writeback never updates or trashes them.
    pub undecryptable_skipped_count: usize,
    pub first_decrypt_error: Option<String>,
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
    pub pending_local_changes: usize,
    /// Server ciphers referenced by more than one local item. Writeback is refused while any
    /// exist: each copy would PUT over the other, so one copy's data would silently be lost.
    pub duplicate_server_refs: Vec<DuplicateServerRefDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateServerRefDto {
    pub server_id: String,
    pub server_name: String,
    pub local_items: Vec<SyncDiffItemDto>,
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

fn non_empty(val: Option<&SecretString>) -> Option<&str> {
    val.map(SecretString::as_str).filter(|v| !v.is_empty())
}

fn passkey_ids(item: &VaultLoginItem) -> BTreeSet<&str> {
    item.fido2_credentials
        .iter()
        .map(|c| c.credential_id.as_str())
        .collect()
}

fn custom_fields_key(item: &VaultLoginItem) -> Vec<(&str, &str, u8)> {
    item.fields
        .iter()
        .map(|f| {
            (
                f.name.as_deref().unwrap_or(""),
                f.value.as_ref().map(SecretString::as_str).unwrap_or(""),
                f.field_type,
            )
        })
        .collect()
}

/// One-line masked summary of a login for the sync preview (never includes secret values).
fn login_summary_line(item: &VaultLoginItem) -> String {
    let has = |present: bool| if present { "有" } else { "无" };
    format!(
        "登录名: {} | 密码: {} | Passkey: {} | TOTP: {} | URL: {} | 备注: {} | 自定义字段: {}",
        if item.username.is_empty() {
            "无"
        } else {
            &item.username
        },
        has(!item.password.is_empty()),
        item.fido2_credentials.len(),
        has(non_empty(item.totp.as_ref()).is_some()),
        item.uris.len(),
        has(non_empty(item.notes.as_ref()).is_some()),
        item.fields.len(),
    )
}

/// Warns when an update would drop data that exists on the server.
pub(crate) fn login_loss_warning(before: &VaultLoginItem, after: &VaultLoginItem) -> Option<String> {
    let mut lost = Vec::new();
    let (before_keys, after_keys) = (passkey_ids(before), passkey_ids(after));
    if after_keys.len() < before_keys.len() {
        lost.push(format!(
            "Passkey 减少 ({} → {})",
            before_keys.len(),
            after_keys.len()
        ));
    }
    if !before.username.is_empty() && after.username.is_empty() {
        lost.push("登录名变为空".to_string());
    }
    if !before.password.is_empty() && after.password.is_empty() {
        lost.push("密码变为空".to_string());
    }
    if non_empty(before.totp.as_ref()).is_some() && non_empty(after.totp.as_ref()).is_none() {
        lost.push("TOTP 2FA 丢失".to_string());
    }
    if lost.is_empty() {
        None
    } else {
        Some(lost.join("；"))
    }
}

/// Lists every sync-relevant difference between the server baseline and the local item.
/// An empty result means "unchanged": this is the single source of truth for change detection,
/// so only fields that are written back to the server are compared (local-only metadata such as
/// `id`, `source_id` or `site_key` is ignored). Empty and missing TOTP/notes are equivalent.
pub(crate) fn login_sync_changes(before: &VaultLoginItem, after: &VaultLoginItem) -> Vec<String> {
    let mut diffs = Vec::new();
    if before.name != after.name {
        diffs.push("修改名称".to_string());
    }
    if before.username != after.username {
        diffs.push("修改用户名".to_string());
    }
    if before.password.as_str() != after.password.as_str() {
        diffs.push("更新密码".to_string());
    }
    let (before_totp, after_totp) = (
        non_empty(before.totp.as_ref()),
        non_empty(after.totp.as_ref()),
    );
    if before_totp != after_totp {
        if before_totp.is_none() {
            diffs.push("补充 TOTP 2FA".to_string());
        } else {
            diffs.push("更新 TOTP 2FA".to_string());
        }
    }
    if non_empty(before.notes.as_ref()) != non_empty(after.notes.as_ref()) {
        diffs.push("合并/更新备注".to_string());
    }
    if before.folder_name != after.folder_name {
        diffs.push(format!(
            "文件夹 → {}",
            after.folder_name.as_deref().unwrap_or("无")
        ));
    }
    if before.favorite != after.favorite {
        diffs.push("更新收藏状态".to_string());
    }
    if before.uris.iter().map(|u| &u.uri).ne(after.uris.iter().map(|u| &u.uri)) {
        if after.uris.len() > before.uris.len() {
            diffs.push(format!(
                "新增 {} 个 URI",
                after.uris.len() - before.uris.len()
            ));
        } else {
            diffs.push("更新 URI 列表".to_string());
        }
    } else if before.uris.iter().zip(&after.uris).any(|(a, b)| {
        a.match_type.as_ref().unwrap_or(&Value::Null) != b.match_type.as_ref().unwrap_or(&Value::Null)
    }) {
        diffs.push("更新网址匹配规则".into());
    }
    if passkey_ids(before) != passkey_ids(after) {
        diffs.push(format!(
            "同步 Passkey（共 {} 个）",
            after.fido2_credentials.len()
        ));
    }
    if custom_fields_key(before) != custom_fields_key(after) {
        diffs.push("更新自定义字段".to_string());
    }
    let (before_hist, after_hist) = (before.password_history.len(), after.password_history.len());
    if after_hist > before_hist {
        diffs.push(format!("归档 {} 条历史密码", after_hist - before_hist));
    } else if after_hist < before_hist {
        diffs.push(format!("移除 {} 条历史密码", before_hist - after_hist));
    } else if before.password_history.iter().zip(&after.password_history).any(|(a, b)| {
        a.last_used_date != b.last_used_date || a.password.as_str() != b.password.as_str()
    }) {
        diffs.push("更新密码历史".into());
    }
    diffs
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullActivity {
    pub pulled_at: String,
    pub incomplete: bool,
    pub entries: Vec<PullChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullChange {
    pub kind: String,
    pub name: String,
    pub username: String,
    pub site: String,
    pub changes: Vec<String>,
    pub warning: Option<String>,
}

impl PullChange {
    fn new(kind: &str, login: &VaultLoginItem) -> Self {
        Self {
            kind: kind.into(),
            name: login.name.clone(),
            username: login.username.clone(),
            site: login.site_display.clone(),
            changes: Vec::new(),
            warning: None,
        }
    }
}

// Compare successful pulls, including changes made by this client. The writeback
// baseline advances independently and must not be used for this comparison.
fn compare_pulls(
    conn: &BitwardenConnection,
    current: &HashMap<String, ServerCipherBaseline>,
    trash: &[TrashedCipherDto],
    skipped: usize,
    now: &str,
) -> Option<PullActivity> {
    conn.source_id.as_ref()?;
    let mut entries = Vec::new();
    let mut previous: HashMap<_, _> = conn.pre_sync_logins.iter()
        .filter_map(|login| Some((login.original_id.as_deref()?, login)))
        .collect();
    let old_trash: HashSet<_> = conn.trashed_items.iter().map(|t| t.server_id.as_str()).collect();
    for (id, cipher) in current {
        let login = &cipher.login;
        if let Some(old) = previous.remove(id.as_str()) {
            let mut row = PullChange::new("updated", login);
            row.changes = login_sync_changes(old, login);
            if row.changes.is_empty() {
                continue;
            }
            row.warning = login_loss_warning(old, login);
            if old.site_key != login.site_key {
                let warning = format!("主站点变化：{} → {}", old.site_display, login.site_display);
                row.warning = Some(match row.warning {
                    Some(other) => format!("{other}；{warning}"),
                    None => warning,
                });
            }
            entries.push(row);
        } else if old_trash.contains(id.as_str()) {
            entries.push(PullChange::new("restored", login));
        } else if conn.undecryptable_skipped_count == 0 {
            entries.push(PullChange::new("added", login));
        }
    }
    let trash_ids: HashSet<_> = trash.iter().map(|t| t.server_id.as_str()).collect();
    for (id, old) in previous {
        if trash_ids.contains(id) {
            entries.push(PullChange::new("trashed", old));
        } else if skipped == 0 {
            entries.push(PullChange::new("missing", old));
        }
    }
    entries.sort_by(|a, b| {
        b.warning.is_some().cmp(&a.warning.is_some())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.username.cmp(&b.username))
    });
    Some(PullActivity {
        pulled_at: now.to_owned(),
        incomplete: skipped > 0 || conn.undecryptable_skipped_count > 0,
        entries,
    })
}

#[derive(Clone)]
pub struct ServerCipherBaseline {
    pub server_id: String,
    pub revision_date: Option<String>,
    /// Decrypted copy of the cipher as it currently exists on the server (refreshed after each
    /// successful writeback). `pre_sync_logins` cannot serve as the baseline: it stays frozen at
    /// pull time for the backup, so written-back items would show up as changed again.
    pub login: VaultLoginItem,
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
    pub pull_activity: Option<PullActivity>,
    pub pre_sync_logins: Vec<VaultLoginItem>,
    pub pre_sync_non_logins: Vec<NonLoginItem>,
    pub org_skipped_count: usize,
    pub undecryptable_skipped_count: usize,
    pub first_decrypt_error: Option<String>,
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
            pull_activity: self.pull_activity.clone(),
            org_skipped_count: self.org_skipped_count,
            undecryptable_skipped_count: self.undecryptable_skipped_count,
            first_decrypt_error: self.first_decrypt_error.clone(),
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
        pull_activity: None,
        org_skipped_count: 0,
        undecryptable_skipped_count: 0,
        first_decrypt_error: None,
        trashed_items: Vec::new(),
        missing_uri_checksum_count: 0,
    }
}

pub fn normalize_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("请输入 Bitwarden / Vaultwarden 服务器地址".to_string());
    }
    // Plain HTTP would expose the master password hash and bearer tokens on the wire,
    // so it is rejected even for localhost / LAN servers.
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("服务器地址格式无效: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("服务器地址必须以 https:// 开头（不支持 http 明文连接）".to_string());
    }
    Ok(trimmed.to_string())
}

fn build_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Also blocks an HTTPS server from redirecting requests down to plain HTTP.
        .https_only(true)
        .user_agent("VaultMerge/0.1.0")
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))
}

/// Bitwarden `DeviceType` enum (bitwarden/clients `device-type.enum.ts`): must match the
/// `desktop` client_id we send — 6 = WindowsDesktop, 7 = MacOsDesktop, 8 = LinuxDesktop.
fn device_type_code() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "7"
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

/// Reads KDF parameters from a prelogin response. Missing fields fall back to Bitwarden's
/// defaults; present-but-invalid values (non-integer, or > u32::MAX, which `as u32` would have
/// silently wrapped into a "valid" small number) are rejected. Range checks happen in
/// `KdfParams::validate`, which `derive_master_key` always runs.
fn parse_prelogin_kdf(pre_obj: &Map<String, Value>) -> Result<KdfParams, String> {
    let param = |key: &str, default: u32| -> Result<u32, String> {
        match get_json_ci(pre_obj, key) {
            None | Some(Value::Null) => Ok(default),
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| format!("Prelogin 返回的 KDF 参数 {key} 无效: {v}")),
        }
    };
    let kdf_params = match param("kdf", 0)? {
        0 => KdfParams::Pbkdf2Sha256 {
            iterations: param("kdfiterations", 600_000)?,
        },
        1 => KdfParams::Argon2id {
            iterations: param("kdfiterations", 3)?,
            memory_mb: param("kdfmemory", 64)?,
            parallelism: param("kdfparallelism", 4)?,
        },
        other => return Err(format!("不支持的 KDF 类型: {other}")),
    };
    kdf_params.validate().map_err(|e| e.to_string())?;
    Ok(kdf_params)
}

/// Performs Bitwarden `/identity/accounts/prelogin` + `/identity/connect/token` authentication,
/// deriving keys locally. The master password, its hash and the 2FA code are held in `Zeroizing`
/// so they are wiped on every exit path (early returns and `?` included), not only the happy path.
pub async fn authenticate(
    server_url_raw: &str,
    email_raw: &str,
    master_password: String,
    two_factor_provider: Option<u8>,
    two_factor_token: Option<String>,
) -> Result<LoginAttemptOutcome, String> {
    let master_password = Zeroizing::new(master_password);
    let two_factor_token = two_factor_token.map(Zeroizing::new);
    let server_url = normalize_server_url(server_url_raw)?;
    let email = email_raw.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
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
        .map_err(|e| format!("连接服务器 prelogin 接口失败: {e}"))?;

    if !pre_resp.status().is_success() {
        let status = pre_resp.status();
        let body = pre_resp.text().await.unwrap_or_default();
        return Err(format!("Prelogin 请求失败 (HTTP {status}): {body}"));
    }

    let pre_json: Value = pre_resp
        .json()
        .await
        .map_err(|e| format!("解析 prelogin 响应失败: {e}"))?;
    let pre_obj = pre_json
        .as_object()
        .ok_or_else(|| "Prelogin 响应格式无效".to_string())?;
    let kdf_params = parse_prelogin_kdf(pre_obj)?;

    // 2. Derive Master Key, Master Password Hash, and Stretched Master Key locally. PBKDF2
    // (600k rounds) / Argon2id (up to 1 GB) take ~1 s of CPU, so run on the blocking pool
    // instead of stalling an async runtime worker.
    let (password_hash, stretched) = tauri::async_runtime::spawn_blocking({
        let email = email.clone();
        move || -> Result<(Zeroizing<String>, SymmetricKey), String> {
            let master_key = derive_master_key(&master_password, &email, &kdf_params)
                .map_err(|e| format!("主密钥派生失败: {e}"))?;
            let password_hash =
                Zeroizing::new(derive_master_password_hash(&master_key, &master_password));
            let stretched =
                stretch_master_key(&master_key).map_err(|e| format!("主密钥扩展失败: {e}"))?;
            Ok((password_hash, stretched))
        }
    })
    .await
    .map_err(|e| format!("密钥派生任务异常: {e}"))??;

    // 3. Token exchange. The form borrows the secrets instead of cloning them, so no
    // un-zeroized copies are left behind (reqwest's encoded body buffer is out of our control).
    let device_id = Uuid::new_v4().to_string();
    let device_type = device_type_code();
    let provider_code = two_factor_provider.map(|p| p.to_string());
    let two_factor_code = two_factor_token
        .as_ref()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty());
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "password"),
        ("username", &email),
        ("password", password_hash.as_str()),
        ("scope", "api offline_access"),
        ("client_id", "desktop"),
        ("deviceType", device_type),
        ("deviceIdentifier", &device_id),
        ("deviceName", "VaultMerge"),
    ];
    if let (Some(provider), Some(code)) = (provider_code.as_deref(), two_factor_code) {
        form.push(("twoFactorProvider", provider));
        form.push(("twoFactorToken", code));
        form.push(("twoFactorRemember", "0"));
    }

    let auth_email_header = URL_SAFE_NO_PAD.encode(email.as_bytes());
    let token_url = format!("{server_url}/identity/connect/token");
    let token_resp = client
        .post(&token_url)
        .header("Auth-Email", auth_email_header)
        .header("Bitwarden-Client-Name", "desktop")
        .header("Bitwarden-Client-Version", "2025.1.0")
        .header("Device-Type", device_type)
        .form(&form)
        .send()
        .await;
    drop(form);
    drop(password_hash);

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

    Ok(LoginAttemptOutcome::Authenticated(Box::new(
        BitwardenConnection {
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
            pull_activity: None,
            pre_sync_logins: Vec::new(),
            pre_sync_non_logins: Vec::new(),
            org_skipped_count: 0,
            undecryptable_skipped_count: 0,
            first_decrypt_error: None,
            trashed_items: Vec::new(),
        },
    )))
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
    if get_json_ci(root_obj, "ciphers").and_then(Value::as_array).is_none() {
        return Err("同步响应缺少有效的 ciphers 列表，已保留上次拉取的数据".into());
    }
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

            // Every field must decrypt, otherwise the whole cipher is skipped. Keeping it with the
            // failed field blank would make that blank the server baseline, and the next edit or
            // merge would PUT it over the real server data (e.g. a Passkey private key).
            let field_error: Cell<Option<String>> = Cell::new(None);
            let dec = |enc: Option<&str>| -> Option<String> {
                decrypt_opt_field(enc, item_key, fallback_key).unwrap_or_else(|e| {
                    let first = field_error.take().unwrap_or(e);
                    field_error.set(Some(first));
                    None
                })
            };
            let take_field_error = |name: &str| {
                field_error
                    .take()
                    .map(|e| format!("条目 {server_id}（{name}）有字段解密失败，已跳过以免回写时覆盖服务器数据: {e}"))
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

            let notes = dec(get_json_ci(c_obj, "notes").and_then(Value::as_str))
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

            if let Some(msg) = take_field_error(&name) {
                record_err(msg);
                continue;
            }

            if item_type != 1 {
                // Decrypt non-login fields with this cipher's key for clean local JSON backup/export
                let mut dec_raw = match decrypt_non_login_json(c_obj, item_key, fallback_key) {
                    Ok(v) => v,
                    Err(e) => {
                        record_err(format!(
                            "条目 {server_id}（{name}）有字段解密失败，已跳过: {e}"
                        ));
                        continue;
                    }
                };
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
                        let fname = dec(get_json_ci(f_obj, "name").and_then(Value::as_str));
                        let fval = dec(get_json_ci(f_obj, "value").and_then(Value::as_str))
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
                        if let (Some(date), Some(pwd)) = (
                            get_json_ci(h_obj, "lastuseddate").and_then(Value::as_str),
                            dec(get_json_ci(h_obj, "password").and_then(Value::as_str)),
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
            let username = dec(login_obj
                .and_then(|l| get_json_ci(l, "username"))
                .and_then(Value::as_str))
            .unwrap_or_default();
            let password = SecretString::from(
                dec(login_obj
                    .and_then(|l| get_json_ci(l, "password"))
                    .and_then(Value::as_str))
                .unwrap_or_default(),
            );
            let totp_plain = dec(login_obj
                .and_then(|l| get_json_ci(l, "totp"))
                .and_then(Value::as_str))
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
                        if let Some(dec_uri) =
                            dec(get_json_ci(u_obj, "uri").and_then(Value::as_str))
                        {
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
                if let Some(dec_uri) = dec(login_obj
                    .and_then(|l| get_json_ci(l, "uri"))
                    .and_then(Value::as_str))
                {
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
                        let cred_id =
                            dec(get_json_ci(cr_obj, "credentialid").and_then(Value::as_str))
                                .unwrap_or_default();
                        if cred_id.is_empty() {
                            continue;
                        }
                        fido2_credentials.push(PasskeyCredential {
                            credential_id: cred_id,
                            key_type: dec(get_json_ci(cr_obj, "keytype").and_then(Value::as_str)),
                            key_algorithm: dec(
                                get_json_ci(cr_obj, "keyalgorithm").and_then(Value::as_str)
                            ),
                            key_curve: dec(get_json_ci(cr_obj, "keycurve").and_then(Value::as_str)),
                            key_value: dec(get_json_ci(cr_obj, "keyvalue").and_then(Value::as_str))
                                .map(SecretString::from),
                            rp_id: dec(get_json_ci(cr_obj, "rpid").and_then(Value::as_str)),
                            user_handle: dec(
                                get_json_ci(cr_obj, "userhandle").and_then(Value::as_str)
                            ),
                            user_name: dec(get_json_ci(cr_obj, "username").and_then(Value::as_str)),
                            counter: dec(get_json_ci(cr_obj, "counter").and_then(Value::as_str)),
                            rp_name: dec(get_json_ci(cr_obj, "rpname").and_then(Value::as_str)),
                            user_display_name: dec(
                                get_json_ci(cr_obj, "userdisplayname").and_then(Value::as_str)
                            ),
                            discoverable: dec(
                                get_json_ci(cr_obj, "discoverable").and_then(Value::as_str)
                            ),
                            creation_date: get_json_ci(cr_obj, "creationdate")
                                .and_then(Value::as_str)
                                .map(ToString::to_string),
                            extra: Map::new(),
                        });
                    }
                }
            }

            if let Some(msg) = take_field_error(&name) {
                record_err(msg);
                continue;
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
                    revision_date: item.revision_date.clone(),
                    login: item.clone(),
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

    conn.pull_activity = compare_pulls(conn, &baseline_ciphers, &trashed_items, decrypt_error_count, &now);
    conn.last_synced_at = Some(now.clone());
    conn.source_id = Some(source_id.clone());
    conn.server_folders_by_name = folder_id_by_name;
    conn.baseline_ciphers = baseline_ciphers;
    conn.pre_sync_folders = folders.clone();
    conn.pre_sync_logins = logins.clone();
    conn.pre_sync_non_logins = non_logins.clone();
    conn.org_skipped_count = org_skipped_count;
    conn.undecryptable_skipped_count = decrypt_error_count;
    conn.first_decrypt_error = first_decrypt_error;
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
        cloud_account: Some(cloud_account_key(conn)),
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
    if !is_enc_string(val) {
        return Ok(Some(val.to_string()));
    }
    match decrypt_string(val, primary_key) {
        Ok(plain) => Ok(Some(plain)),
        Err(primary_err) => match fallback_key.map(|fb| decrypt_string(val, fb)) {
            Some(Ok(plain)) => Ok(Some(plain)),
            _ => Err(primary_err.to_string()),
        },
    }
}

/// Any `<digits>.` prefix is a Bitwarden EncString type tag. Unknown types (e.g. newer COSE
/// types) must reach `decrypt_string` and fail; passing them through as plaintext would make the
/// ciphertext itself the "password" and a later writeback would store that garbage.
fn is_enc_string(val: &str) -> bool {
    val.split_once('.').is_some_and(|(tag, rest)| {
        !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_digit()) && !rest.is_empty()
    })
}

fn decrypt_non_login_json(
    c_obj: &Map<String, Value>,
    primary_key: &SymmetricKey,
    fallback_key: Option<&SymmetricKey>,
) -> Result<Value, String> {
    let decrypt_value = |v: &Value| -> Result<Value, String> {
        match v {
            Value::String(s) if is_enc_string(s) => Ok(Value::String(
                decrypt_opt_field(Some(s), primary_key, fallback_key)?.unwrap_or_default(),
            )),
            Value::Object(nested) => decrypt_non_login_json(nested, primary_key, fallback_key),
            other => Ok(other.clone()),
        }
    };
    let mut out = Map::new();
    for (k, v) in c_obj {
        if k.eq_ignore_ascii_case("key") {
            continue;
        }
        let dec = match v {
            Value::Array(arr) => {
                Value::Array(arr.iter().map(decrypt_value).collect::<Result<_, _>>()?)
            }
            other => decrypt_value(other)?,
        };
        out.insert(k.clone(), dec);
    }
    Ok(Value::Object(out))
}

/// Computes an exact preview diff between the current deduplicated `VaultSession` and
/// the pulled personal server baseline (Creates / Updates / Soft-Deletes to Trash).
pub fn compute_sync_diff(conn: &BitwardenConnection, session: &VaultSession) -> SyncDiffPlanDto {
    let mut cloud_creates = 0;
    let mut folders_to_create_set: BTreeSet<String> = BTreeSet::new();
    let mut creates = Vec::new();
    let mut updates = Vec::new();
    let mut seen_server_ids: HashSet<String> = HashSet::new();
    let mut refs_by_server_id: BTreeMap<&str, Vec<&VaultLoginItem>> = BTreeMap::new();
    let mut unchanged_count = 0usize;

    for login in &session.logins {
        // Never touch organization items
        if login.organization_id.is_some() {
            continue;
        }

        if let Some(fname) = login
            .folder_name
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            if !conn.server_folders_by_name.contains_key(fname) {
                folders_to_create_set.insert(fname.to_string());
            }
        }

        if let Some(orig_id) = &login.original_id {
            if let Some(baseline) = conn.baseline_ciphers.get(orig_id) {
                seen_server_ids.insert(orig_id.clone());
                refs_by_server_id
                    .entry(orig_id.as_str())
                    .or_default()
                    .push(login);
                let changes = login_sync_changes(&baseline.login, login);
                if changes.is_empty() {
                    unchanged_count += 1;
                } else {
                    let data_loss_warning = login_loss_warning(&baseline.login, login);
                    updates.push(SyncDiffItemDto {
                        local_id: Some(login.id.clone()),
                        server_id: Some(orig_id.clone()),
                        name: login.name.clone(),
                        site_display: login.site_display.clone(),
                        username: login.username.clone(),
                        changes,
                        before_summary: Some(login_summary_line(&baseline.login)),
                        after_summary: Some(login_summary_line(login)),
                        data_loss_warning,
                    });
                }
                continue;
            }
        }

        let from_this_account = login.source_id.as_str() == conn.source_id.as_deref().unwrap_or("");
        if from_this_account {
            cloud_creates += 1;
        }
        let create_label = if from_this_account && login.original_id.is_some() {
            "云端已不存在此条目（可能已在其他设备删除），回写将重新创建"
        } else {
            "新增条目（来自外部导入）"
        };
        creates.push(SyncDiffItemDto {
            local_id: Some(login.id.clone()),
            server_id: None,
            name: login.name.clone(),
            site_display: login.site_display.clone(),
            username: login.username.clone(),
            changes: vec![create_label.to_string()],
            before_summary: None,
            after_summary: Some(login_summary_line(login)),
            data_loss_warning: None,
        });
    }

    let mut trashes: Vec<SyncDiffItemDto> = conn
        .baseline_ciphers
        .values()
        .filter(|b| !seen_server_ids.contains(&b.server_id))
        .map(|b| {
            let passkey_count = b.login.fido2_credentials.len();
            let warn = if passkey_count > 0 {
                Some(format!(
                    "此待移入回收站条目含 {} 个 Passkey，请确认主记录已保留该 Passkey",
                    passkey_count
                ))
            } else {
                None
            };
            SyncDiffItemDto {
                local_id: None,
                server_id: Some(b.server_id.clone()),
                name: b.login.name.clone(),
                site_display: b.login.site_display.clone(),
                username: b.login.username.clone(),
                changes: vec!["将移入服务器回收站（可恢复）".to_string()],
                before_summary: Some(login_summary_line(&b.login)),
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

    let duplicate_server_refs: Vec<DuplicateServerRefDto> = refs_by_server_id
        .into_iter()
        .filter(|(_, items)| items.len() > 1)
        .map(|(server_id, items)| DuplicateServerRefDto {
            server_id: server_id.to_string(),
            server_name: conn
                .baseline_ciphers
                .get(server_id)
                .map(|b| b.login.name.clone())
                .unwrap_or_default(),
            local_items: items
                .into_iter()
                .map(|login| SyncDiffItemDto {
                    local_id: Some(login.id.clone()),
                    server_id: Some(server_id.to_string()),
                    name: login.name.clone(),
                    site_display: login.site_display.clone(),
                    username: login.username.clone(),
                    changes: vec!["与其他本地条目指向同一个云端条目".to_string()],
                    before_summary: None,
                    after_summary: Some(login_summary_line(login)),
                    data_loss_warning: None,
                })
                .collect(),
        })
        .collect();

    SyncDiffPlanDto {
        server_url: conn.server_url.clone(),
        email: conn.email.clone(),
        pending_local_changes: updates.len() + trashes.len() + cloud_creates,
        folders_to_create,
        creates,
        updates,
        trashes,
        unchanged_count,
        org_skipped_count: conn.org_skipped_count,
        has_changes: has_changes || !duplicate_server_refs.is_empty(),
        duplicate_server_refs,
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

const PRESYNC_BACKUP_PREFIX: &str = "vaultmerge-presync-backup-";
/// Retention applies only to managed encrypted snapshots within this account's directory.
pub const PRESYNC_BACKUP_KEEP: usize = 10;

fn is_presync_backup_name(name: &str) -> bool {
    let Some(stem) = name.strip_prefix(PRESYNC_BACKUP_PREFIX)
        .and_then(|s| s.strip_suffix(".vmvault")) else { return false };
    let Some((ts, uuid)) = stem.rsplit_once('-') else { return false };
    ts.len() == 24 && ts.as_bytes()[8] == b'-'
        && ts.bytes().enumerate().all(|(i, b)| i == 8 || b.is_ascii_digit())
        && uuid.len() == 32 && uuid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Deletes the oldest pre-sync backups in `dir`, keeping `keep` in total. `protect` (the backup
/// just written) is always kept and counts toward `keep`, even if a backward clock change made
/// its name sort oldest. Only regular files with our exact name pattern are considered; symlinks
/// and directories are skipped. Note: deletion does not securely wipe the data on disk.
fn prune_presync_backups(dir: &Path, keep: usize, protect: &Path) -> Result<usize, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("读取备份目录失败: {e}"))?;
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取备份目录失败: {e}"))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        // `file_type` does not follow symlinks
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        if is_file && is_presync_backup_name(&name) && path != protect {
            candidates.push((name, path));
        }
    }
    // Timestamp names sort chronologically; newest first
    candidates.sort_by(|a, b| b.0.cmp(&a.0));

    let mut removed = 0usize;
    let mut failures = Vec::new();
    for (name, path) in candidates.into_iter().skip(keep.saturating_sub(1)) {
        match std::fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(e) => failures.push(format!("{name}: {e}")),
        }
    }
    if failures.is_empty() {
        Ok(removed)
    } else {
        Err(format!(
            "清理旧写前备份时有 {} 个文件删除失败（{}）",
            failures.len(),
            failures.join("；")
        ))
    }
}

fn server_login(item: &VaultLoginItem, folder_id: Option<String>) -> VaultLoginItem {
    let mut login = item.clone();
    login.folder_id = folder_id;
    login
}

// Never silently turn a failed folder creation into a move to the root.
// Keep the original server ID for untouched folders, including duplicate names.
fn write_folder_id(
    conn: &BitwardenConnection,
    item: &VaultLoginItem,
    server_id: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(previous) = server_id.and_then(|id| conn.baseline_ciphers.get(id)) {
        if previous.login.folder_name == item.folder_name && previous.login.folder_id.is_some() {
            return Ok(previous.login.folder_id.clone());
        }
    }
    let Some(name) = item.folder_name.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    conn.server_folders_by_name.get(name).filter(|id| !id.is_empty()).cloned()
        .map(Some).ok_or_else(|| format!("未取得文件夹「{name}」的云端 ID，已跳过「{}」", item.name))
}

/// The last confirmed server state includes successful writes since the last pull.
/// Never use the edited local workspace or a stale pull as the rollback snapshot.
pub fn write_presync_backup_snapshot(
    conn: &BitwardenConnection,
    backup_dir: &Path,
    password: &str,
) -> Result<PathBuf, String> {
    let scope = Sha256::digest(cloud_account_key(conn).as_bytes());
    let dir = backup_dir.join(format!("account-{}", &format!("{scope:x}")[..24]));
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建写前备份目录失败: {e}"))?;
    let ts = Utc::now().format("%Y%m%d-%H%M%S%9f");
    let file_path = dir.join(format!("{PRESYNC_BACKUP_PREFIX}{ts}-{}.vmvault", Uuid::new_v4().simple()));
    let mut snapshot = VaultSession::new();
    snapshot.folders = conn.pre_sync_folders.clone();
    snapshot.non_logins = conn.pre_sync_non_logins.clone();
    let mut folder_ids: HashSet<_> = snapshot.folders.iter().map(|f| f.id.clone()).collect();
    for (name, id) in &conn.server_folders_by_name {
        if folder_ids.insert(id.clone()) {
            snapshot.folders.push(FolderRecord { id: id.clone(), name: name.clone(), source_id: String::new() });
        }
    }
    snapshot.logins = conn.baseline_ciphers.values().map(|baseline| {
        let mut item = baseline.login.clone();
        item.original_id = Some(baseline.server_id.clone());
        if let Some(date) = &baseline.revision_date {
            item.revision_date = Some(date.clone());
        }
        item
    }).collect();
    crate::local_vault::save_snapshot(&snapshot, &file_path, password)?;
    Ok(file_path)
}

/// Number of local changes that a re-pull would silently discard: edits / merges on server items
/// (`updates`), merged-away or deleted server items (`trashes`), and cloud-sourced items that no
/// longer exist on the server (`creates` from this account's source, kept after a reconnect).
/// New items imported from other files survive a re-pull, so they are not counted.
pub fn pending_server_change_count(conn: &BitwardenConnection, session: &VaultSession) -> usize {
    compute_sync_diff(conn, session).pending_local_changes
}

/// Identifies the vault account behind a cloud source. The user id (JWT `sub`) is stable even if
/// the email changes; email is the fallback when the token carries no `sub`.
fn cloud_account_key(conn: &BitwardenConnection) -> String {
    let account = conn.user_id.as_deref().unwrap_or(&conn.email);
    format!("{}|{}", conn.server_url, account)
}

/// After a disconnect + re-login, the previous pull of the same account is still in the session
/// next to the fresh pull, so every server cipher would have two local copies. Reconciles item by
/// item against the fresh server state (`conn` baseline), never discarding local work:
/// - unchanged on the server side and locally: the old copy is dropped (fresh copy is identical);
/// - edited locally: the old copy is kept as the working copy and the fresh copy dropped, so the
///   edit shows up in the diff preview as a normal update for review;
/// - no longer on the server (e.g. deleted on another device): the old copy is kept and the
///   preview labels it as a re-create, so the user decides.
///
/// Kept items move into the fresh source so the re-pull guard covers them from now on.
/// Returns the number of old items kept (edited + no longer on server).
pub fn reconcile_previous_cloud_source(
    conn: &BitwardenConnection,
    session: &mut VaultSession,
) -> usize {
    let Some(new_source_id) = conn.source_id.clone() else {
        return 0;
    };
    let account = cloud_account_key(conn);
    let old_source_ids: HashSet<String> = session
        .sources
        .iter()
        .filter(|s| s.id != new_source_id && s.cloud_account.as_deref() == Some(account.as_str()))
        .map(|s| s.id.clone())
        .collect();
    if old_source_ids.is_empty() {
        return 0;
    }

    let mut drop_ids: HashSet<String> = HashSet::new();
    let mut superseded_server_ids: HashSet<String> = HashSet::new();
    let mut kept = 0usize;
    for old in session
        .logins
        .iter()
        .filter(|l| old_source_ids.contains(&l.source_id))
    {
        let baseline = old
            .original_id
            .as_ref()
            .and_then(|sid| conn.baseline_ciphers.get(sid));
        match baseline {
            Some(b) if login_sync_changes(&b.login, old).is_empty() => {
                drop_ids.insert(old.id.clone());
            }
            Some(b) => {
                superseded_server_ids.insert(b.server_id.clone());
                kept += 1;
            }
            None => kept += 1,
        }
    }

    session.logins.retain(|l| {
        let fresh_superseded = l.source_id == new_source_id
            && l.original_id
                .as_ref()
                .is_some_and(|sid| superseded_server_ids.contains(sid));
        !drop_ids.contains(&l.id) && !fresh_superseded
    });
    for item in session.logins.iter_mut() {
        if old_source_ids.contains(&item.source_id) {
            item.source_id = new_source_id.clone();
            item.is_from_primary = true;
        }
    }
    // Folders / non-logins of the old pull are re-delivered by the fresh pull
    session
        .folders
        .retain(|f| !old_source_ids.contains(&f.source_id));
    session
        .non_logins
        .retain(|n| !old_source_ids.contains(&n.source_id));
    session.sources.retain(|s| !old_source_ids.contains(&s.id));
    let login_count = session
        .logins
        .iter()
        .filter(|l| l.source_id == new_source_id)
        .count();
    if let Some(src) = session.sources.iter_mut().find(|s| s.id == new_source_id) {
        src.login_count = login_count;
    }
    // Undo checkpoints reference the pre-reconcile item set (like `remove_source`)
    session.clear_undo_history();
    kept
}

/// Circuit breaker against mass deletion: refuses a writeback that would move most of the
/// pulled vault to the server Trash. Normal dedup trashes only the redundant copies; a plan that
/// trashes more than half of a non-trivial vault almost always means the local session lost the
/// server items (e.g. the cloud source was removed), not that the user meant to delete them.
const MASS_TRASH_MIN_BASELINE: usize = 10;

fn check_mass_trash(trash_count: usize, baseline_count: usize) -> Result<(), String> {
    if baseline_count >= MASS_TRASH_MIN_BASELINE && trash_count * 2 > baseline_count {
        return Err(format!(
            "安全熔断：本次回写将把云端 {baseline_count} 条中的 {trash_count} 条移入回收站（超过一半），已拒绝执行。\
             这通常意味着本地工作区丢失了云端条目（例如移除了云端数据源）。请重新拉取后再操作。"
        ));
    }
    Ok(())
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
    backup_password: Zeroizing<String>,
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
        check_mass_trash(plan.trashes.len(), conn.baseline_ciphers.len())?;
        if !plan.duplicate_server_refs.is_empty() {
            return Err(format!(
                "有 {} 个云端条目同时对应多条本地记录，回写会让它们互相覆盖。请先在「重复与冲突」页合并或删除多余副本。",
                plan.duplicate_server_refs.len()
            ));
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
    let backup_path = write_presync_backup_snapshot(conn, backup_dir, &backup_password)?;
    drop(backup_password);

    let client = build_http_client()?;
    ensure_fresh_access_token(conn, &client).await?;
    let mut folders_created = 0usize;
    let mut created_count = 0usize;
    let mut updated_count = 0usize;
    let mut trashed_count = 0usize;
    let mut errors = Vec::new();
    let mut newly_assigned_ids: Vec<(String, String, Option<String>)> = Vec::new();
    let mut server_revisions = HashMap::new();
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
                        if fid.is_empty() {
                            errors.push(format!("创建文件夹「{folder_name}」返回空 ID"));
                            continue;
                        }
                        conn.server_folders_by_name
                            .insert(folder_name.clone(), fid.to_string());
                        folders_created += 1;
                        continue;
                    }
                }
                errors.push(format!("创建文件夹「{folder_name}」未返回 ID"));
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

        let folder_id = match write_folder_id(conn, item, None) {
            Ok(id) => id,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };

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
                let mut server_id_recorded = false;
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
                        if let Some(revision) = &new_rev {
                            server_revisions.insert(local_id.clone(), revision.clone());
                        }
                        conn.baseline_ciphers.insert(
                            new_id.to_string(),
                            ServerCipherBaseline {
                                server_id: new_id.to_string(),
                                revision_date: new_rev,
                                login: server_login(item, folder_id.clone()),
                                missing_uri_checksum: false,
                            },
                        );
                        newly_assigned_ids.push((
                            local_id.clone(),
                            new_id.to_string(),
                            folder_id,
                        ));
                        server_id_recorded = true;
                    }
                }
                // Without the server ID the local item stays "new" and the next writeback would
                // POST it again; surfacing it as an error also blocks the Trash step below.
                if !server_id_recorded {
                    errors.push(format!(
                        "新增条目「{}」已写入服务器，但响应中缺少条目 ID；请先重新拉取再回写，避免重复创建",
                        diff_item.name
                    ));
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

        let folder_id = match write_folder_id(conn, item, Some(server_id)) {
            Ok(id) => id,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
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
                    });
                if let Some(revision) = &new_rev {
                    server_revisions.insert(local_id.clone(), revision.clone());
                }
                let new_rev = new_rev.or_else(|| last_known_rev.map(ToString::to_string));
                conn.baseline_ciphers.insert(
                    server_id.clone(),
                    ServerCipherBaseline {
                        server_id: server_id.clone(),
                        revision_date: new_rev,
                        login: server_login(item, folder_id.clone()),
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

    // Commit the result locally whenever the server actually changed. A poisoned lock is
    // recovered instead of skipped: the Vec data stays valid after a panic elsewhere, and losing
    // the new server IDs would make the next writeback create the same ciphers again.
    let server_changed = folders_created + created_count + updated_count + trashed_count > 0;
    if server_changed {
        session_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .commit_server_writeback(&newly_assigned_ids, &updated_folder_ids, &server_revisions);
    }

    // Pruned last: a pruning failure is only a warning and must not reach the `errors` check
    // that gates the Trash step above.
    if let Err(e) = prune_presync_backups(backup_path.parent().unwrap(), PRESYNC_BACKUP_KEEP, &backup_path) {
        errors.push(format!("警告：{e}"));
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

/// Server ciphers needing a `uriChecksum` repair, taken from the server baseline only. Using the
/// local workspace copy instead would push un-reviewed local edits / merges to the server with
/// no diff preview, and two local copies of one cipher would overwrite each other.
fn collect_checksum_repairs(conn: &BitwardenConnection) -> Vec<(String, VaultLoginItem)> {
    let mut out: Vec<(String, VaultLoginItem)> = conn
        .baseline_ciphers
        .values()
        .filter(|b| b.missing_uri_checksum && !b.login.uris.is_empty())
        .map(|b| (b.server_id.clone(), b.login.clone()))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Batch-repairs all pulled personal login ciphers on the server whose `login.uris` lack
/// `uriChecksum` (so modern Bitwarden clients display every saved Website URI cleanly).
pub async fn repair_missing_uri_checksums(
    conn: &mut BitwardenConnection,
    backup_dir: &Path,
    backup_password: Zeroizing<String>,
) -> Result<SyncWritebackResultDto, String> {
    let items_to_repair = collect_checksum_repairs(conn);

    if items_to_repair.is_empty() {
        return Err("当前云端没有缺少 uriChecksum 的登录条目".to_string());
    }

    let backup_path = write_presync_backup_snapshot(conn, backup_dir, &backup_password)?;
    drop(backup_password);
    let client = build_http_client()?;
    ensure_fresh_access_token(conn, &client).await?;
    let mut updated_count = 0usize;
    let mut errors = Vec::new();

    for (server_id, item) in &items_to_repair {
        let folder_id = match write_folder_id(conn, item, Some(server_id)) {
            Ok(id) => id,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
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
                        revision_date: new_rev,
                        login: item.clone(),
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

    // Pruned last: a pruning failure is only a warning and must not reach the `errors` check
    // that gates the Trash step above.
    if let Err(e) = prune_presync_backups(backup_path.parent().unwrap(), PRESYNC_BACKUP_KEEP, &backup_path) {
        errors.push(format!("警告：{e}"));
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

    #[test]
    fn server_url_requires_https() {
        assert_eq!(
            normalize_server_url("  HTTPS://vault.example.com/ ").unwrap(),
            "HTTPS://vault.example.com"
        );
        for url in ["http://vault.example.com", "http://localhost:8080", "vault.example.com", "ftp://x"] {
            assert!(normalize_server_url(url).is_err(), "{url} should be rejected");
        }
    }

    fn make_test_sym_key() -> SymmetricKey {
        let mk = derive_master_key(
            "test-master-password",
            "alice@example.com",
            &KdfParams::Pbkdf2Sha256 { iterations: 5000 },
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
                    revision_date: Some("2026-01-01T00:00:00.000Z".to_string()),
                    login: l.clone(),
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
            pull_activity: None,
            pre_sync_logins: vec![], // Simulate an empty pull followed by successful creates.
            pre_sync_non_logins: vec![],
            org_skipped_count: 0,
            undecryptable_skipped_count: 0,
            first_decrypt_error: None,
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

        // Verify mandatory pre-sync backup writes a valid encrypted snapshot
        let tmp_dir = std::env::temp_dir().join(format!("vaultmerge_presync_{}", Uuid::new_v4()));
        let pass = "test-only backup phrase";
        assert!(write_presync_backup_snapshot(&conn, &tmp_dir, "short").is_err());
        let backup_path = write_presync_backup_snapshot(&conn, &tmp_dir, pass).unwrap();
        assert!(is_presync_backup_name(backup_path.file_name().unwrap().to_str().unwrap()));
        let restored = crate::local_vault::read(&backup_path, pass).unwrap();
        assert_eq!(restored.logins.len(), conn.baseline_ciphers.len());
        assert!(restored.logins.iter().all(|l| l.folder_name.as_deref() != Some("Work")));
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
            pull_activity: None,
            pre_sync_logins: vec![],
            pre_sync_non_logins: vec![],
            org_skipped_count: 0,
            undecryptable_skipped_count: 0,
            first_decrypt_error: None,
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

    #[test]
    fn test_login_sync_changes_compares_only_server_fields() {
        let bw_json = r#"{
            "encrypted": false,
            "items": [{
                "id": "srv-1", "type": 1, "name": "GitHub",
                "login": {
                    "uris": [{ "uri": "https://github.com" }],
                    "username": "alice", "password": "StrongPassword!123"
                },
                "passwordHistory": [{ "password": "Old1", "lastUsedDate": "2025-01-01T00:00:00Z" }]
            }]
        }"#;
        let parsed = parse_bitwarden_json_str(bw_json, "s-srv", "server", true).unwrap();
        let server = &parsed.logins[0];

        // Local-only metadata differs, empty TOTP/notes equal missing ones -> unchanged
        let mut local = server.clone();
        local.id = "local-uuid".to_string();
        local.source_id = "other-source".to_string();
        local.site_key = "domain:other".to_string();
        local.totp = Some(SecretString::from(""));
        local.notes = Some(SecretString::from(""));
        assert!(login_sync_changes(server, &local).is_empty());

        local.password = SecretString::from("N3w!Pass");
        local.totp = Some(SecretString::from("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            login_sync_changes(server, &local),
            vec!["更新密码".to_string(), "补充 TOTP 2FA".to_string()]
        );

        let mut changed = server.clone();
        changed.uris[0].match_type = Some(Value::Null);
        assert!(login_sync_changes(server, &changed).is_empty());
        changed.uris[0].match_type = Some(Value::from(3));
        changed.password_history[0].password = SecretString::from("Other");
        assert_eq!(login_sync_changes(server, &changed), ["更新网址匹配规则", "更新密码历史"]);

        // Shrinking password history is a server-visible change and must not count as unchanged
        let mut trimmed = server.clone();
        trimmed.password_history.clear();
        assert_eq!(
            login_sync_changes(server, &trimmed),
            vec!["移除 1 条历史密码".to_string()]
        );

        let mut emptied = server.clone();
        emptied.password = SecretString::from("");
        assert_eq!(
            login_loss_warning(server, &emptied).as_deref(),
            Some("密码变为空")
        );
    }

    fn empty_test_conn(sym_key: SymmetricKey) -> BitwardenConnection {
        BitwardenConnection {
            server_url: "https://vault.example.com".to_string(),
            email: "alice@example.com".to_string(),
            user_id: None,
            device_id: "dev-1".to_string(),
            access_token: SecretString::from("token"),
            refresh_token: None,
            sym_key,
            last_synced_at: None,
            source_id: None,
            server_folders_by_name: HashMap::new(),
            baseline_ciphers: HashMap::new(),
            pre_sync_folders: vec![],
            pull_activity: None,
            pre_sync_logins: vec![],
            pre_sync_non_logins: vec![],
            org_skipped_count: 0,
            undecryptable_skipped_count: 0,
            first_decrypt_error: None,
            trashed_items: vec![],
        }
    }

    /// Replaces the MAC of a valid type-2 EncString with the MAC of another ciphertext.
    fn tamper_mac(enc: &str, key: &SymmetricKey) -> String {
        let other = encrypt_string("other", key).unwrap();
        let (head, _) = enc.rsplit_once('|').unwrap();
        let (_, other_mac) = other.rsplit_once('|').unwrap();
        format!("{head}|{other_mac}")
    }

    #[test]
    fn pull_activity_tracks_only_successful_pulls_without_secret_values() {
        let key = make_test_sym_key();
        let mut conn = empty_test_conn(key.clone());
        let enc = |s: &str| encrypt_string(s, &key).unwrap();
        let login = |id: &str| serde_json::json!({
            "id": id, "type": 1, "name": enc(id),
            "login": {"username": enc("alice"), "password": enc("history-test-secret"),
                "totp": enc("private-totp"), "uris": [{"uri": enc("https://a.example.org")}],
                "fido2Credentials": [{"credentialId": enc("key-id"), "keyValue": enc("key-material")}]}
        });
        let first = serde_json::json!({"ciphers": [login("changed"),login("gone"),login("trash"),login("same")]});
        parse_sync_response_json(&mut conn, first.as_object().unwrap(), "a".into()).unwrap();
        assert!(conn.pull_activity.is_none());
        let mut changed = login("changed");
        changed["login"] = serde_json::json!({"username": enc("alice"),
            "uris": [{"uri":enc("https://new.example.com")}]});
        let mut trash = login("trash");
        trash["deletedDate"] = serde_json::json!("2026-12-17T00:00:00Z");
        let second = serde_json::json!({"ciphers": [changed, trash, login("same"), login("new")]});
        parse_sync_response_json(&mut conn, second.as_object().unwrap(), "b".into()).unwrap();
        let report = conn.pull_activity.as_ref().unwrap();
        assert_eq!(report.entries.len(), 4);
        for kind in ["updated", "added", "trashed", "missing"] {
            assert!(report.entries.iter().any(|e| e.kind == kind));
        }
        let warning = report.entries[0].warning.as_deref().unwrap();
        for label in ["密码", "TOTP", "Passkey", "主站点"] {
            assert!(warning.contains(label));
        }
        let wire = serde_json::to_string(report).unwrap();
        for secret in ["history-test-secret", "private-totp", "key-material", "key-id"] {
            assert!(!wire.contains(secret));
        }
        assert!(parse_sync_response_json(&mut conn, &Map::new(), "bad".into()).is_err());
        assert_eq!(conn.source_id.as_deref(), Some("b"));
        parse_sync_response_json(&mut conn, first.as_object().unwrap(), "c".into()).unwrap();
        assert!(conn.pull_activity.as_ref().unwrap().entries.iter().any(|e| e.kind == "restored"));
        parse_sync_response_json(&mut conn, first.as_object().unwrap(), "d".into()).unwrap();
        assert!(conn.pull_activity.as_ref().unwrap().entries.is_empty());
    }

    #[test]
    fn incomplete_pulls_do_not_report_spurious_disappearances_or_additions() {
        let (mut conn, file) = conn_with_server_items(2);
        conn.pre_sync_logins = file.logins;
        let mut partial = conn.baseline_ciphers.clone();
        partial.remove("srv-0");
        let report = compare_pulls(&conn, &partial, &[], 1, "now").unwrap();
        assert!(report.incomplete && report.entries.is_empty());
        conn.pre_sync_logins.clear();
        conn.undecryptable_skipped_count = 1;
        let report = compare_pulls(&conn, &partial, &[], 0, "now").unwrap();
        assert!(report.incomplete && report.entries.is_empty());
    }

    #[test]
    fn test_pull_skips_cipher_when_any_field_fails_to_decrypt() {
        let key = make_test_sym_key();
        let enc = |s: &str| encrypt_string(s, &key).unwrap();
        let login = |id: &str, password: String, key_value: String| {
            serde_json::json!({
                "id": id, "type": 1, "name": enc(id),
                "login": {
                    "username": enc("alice"),
                    "password": password,
                    "uris": [{ "uri": enc("https://github.com"), "match": null }],
                    "fido2Credentials": [{ "credentialId": enc("cred-1"), "keyValue": key_value }]
                }
            })
        };
        let sync_json = serde_json::json!({
            "ciphers": [
                login("good", enc("Pass!1"), enc("private-key")),
                login("bad-mac", tamper_mac(&enc("Pass!2"), &key), enc("private-key")),
                // Unknown EncString type must not be passed through as plaintext
                login("unknown-type", enc("Pass!3"), "7.c29tZS1jb3NlLWJsb2I=".to_string()),
                {
                    "id": "bad-card", "type": 3, "name": enc("Visa"),
                    "card": { "number": tamper_mac(&enc("4111111111111111"), &key) }
                }
            ]
        });

        let mut conn = empty_test_conn(key.clone());
        let parsed =
            parse_sync_response_json(&mut conn, sync_json.as_object().unwrap(), "s".into())
                .unwrap();

        assert_eq!(parsed.logins.len(), 1);
        assert_eq!(parsed.logins[0].original_id.as_deref(), Some("good"));
        assert!(parsed.non_logins.is_empty());
        assert_eq!(conn.baseline_ciphers.len(), 1);
        assert_eq!(conn.undecryptable_skipped_count, 3);
        assert_eq!(conn.status_dto().undecryptable_skipped_count, 3);
        assert!(conn.first_decrypt_error.is_some());
    }

    #[test]
    fn test_parse_prelogin_kdf_rejects_malicious_parameters() {
        let parse = |v: serde_json::Value| parse_prelogin_kdf(v.as_object().unwrap());
        assert!(matches!(
            parse(serde_json::json!({ "kdf": 0, "kdfIterations": 600000 })),
            Ok(KdfParams::Pbkdf2Sha256 {
                iterations: 600_000
            })
        ));
        assert!(matches!(
            parse(
                serde_json::json!({ "kdf": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4 })
            ),
            Ok(KdfParams::Argon2id {
                iterations: 3,
                memory_mb: 64,
                parallelism: 4
            })
        ));
        // Downgrade to a trivially crackable hash
        assert!(parse(serde_json::json!({ "kdf": 0, "kdfIterations": 1 })).is_err());
        // 2^32 + 600000 used to wrap to 600000 through `as u32`
        assert!(parse(serde_json::json!({ "kdf": 0, "kdfIterations": 4_295_567_296u64 })).is_err());
        // Memory exhaustion
        assert!(
            parse(serde_json::json!({ "kdf": 1, "kdfIterations": 3, "kdfMemory": 1_000_000 }))
                .is_err()
        );
        assert!(parse(serde_json::json!({ "kdf": 0, "kdfIterations": "600000" })).is_err());
        assert!(parse(serde_json::json!({ "kdf": 9 })).is_err());
    }

    fn conn_with_server_items(count: usize) -> (BitwardenConnection, ParsedVaultFile) {
        let items: Vec<serde_json::Value> = (0..count)
            .map(|i| {
                serde_json::json!({
                    "id": format!("srv-{i}"), "type": 1, "name": format!("Site {i}"),
                    "login": { "uris": [{ "uri": format!("https://site{i}.example.com") }],
                               "username": "alice", "password": format!("Pass!{i}") }
                })
            })
            .collect();
        let json = serde_json::json!({ "encrypted": false, "items": items }).to_string();
        let parsed = parse_bitwarden_json_str(&json, "s-srv", "server", true).unwrap();
        let mut conn = empty_test_conn(make_test_sym_key());
        conn.source_id = Some("s-srv".to_string());
        for l in &parsed.logins {
            let sid = l.original_id.clone().unwrap();
            conn.baseline_ciphers.insert(
                sid.clone(),
                ServerCipherBaseline {
                    server_id: sid,
                    revision_date: None,
                    login: l.clone(),
                    missing_uri_checksum: false,
                },
            );
        }
        (conn, parsed)
    }

    #[test]
    fn missing_folder_never_becomes_an_implicit_move_to_root() {
        let (mut conn, file) = conn_with_server_items(1);
        let mut item = file.logins[0].clone();
        item.folder_name = Some("Work".into());
        item.folder_id = Some("external".into());
        assert!(write_folder_id(&conn, &item, None).is_err());
        assert!(write_folder_id(&conn, &item, Some("srv-0")).is_err());
        conn.server_folders_by_name.insert("Work".into(), "new".into());
        assert_eq!(write_folder_id(&conn, &item, None).unwrap().as_deref(), Some("new"));
        conn.baseline_ciphers.get_mut("srv-0").unwrap().login =
            server_login(&item, Some("original".into()));
        assert_eq!(write_folder_id(&conn, &item, Some("srv-0")).unwrap().as_deref(), Some("original"));
        item.folder_name = None;
        assert_eq!(write_folder_id(&conn, &item, Some("srv-0")).unwrap(), None);
    }

    #[test]
    fn test_pending_changes_and_mass_trash_circuit_breaker() {
        let (conn, parsed) = conn_with_server_items(12);
        let mut session = VaultSession::new();
        session.add_parsed_file(parsed);
        assert_eq!(pending_server_change_count(&conn, &session), 0);

        // A new item from another file is not lost by a re-pull, so it is not "pending"
        let csv =
            "Title,URL,Username,Password,Notes,OTPAuth\nNew,https://new.example.org,bob,P!1,,\n";
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s-ext", "a.csv", false).unwrap(),
        );
        assert_eq!(pending_server_change_count(&conn, &session), 0);

        let first = session.logins[0].id.clone();
        session.delete_item(&first).unwrap();
        assert_eq!(pending_server_change_count(&conn, &session), 1);
        let plan = compute_sync_diff(&conn, &session);
        assert!(check_mass_trash(plan.trashes.len(), conn.baseline_ciphers.len()).is_ok());

        // Removing the cloud source would trash the whole vault: must be blocked
        session.remove_source("s-srv");
        let plan = compute_sync_diff(&conn, &session);
        assert_eq!(plan.trashes.len(), 12);
        assert!(check_mass_trash(plan.trashes.len(), conn.baseline_ciphers.len()).is_err());
        // Small vaults (< 10) are not subject to the ratio rule
        assert!(check_mass_trash(3, 4).is_ok());
    }

    #[test]
    fn test_prune_presync_backups_keeps_newest_and_ignores_unrelated_files() {
        let dir = std::env::temp_dir().join(format!("vaultmerge_prune_{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let name = |day: u32| format!("{PRESYNC_BACKUP_PREFIX}202601{day:02}-120000000000000-0123456789abcdef0123456789abcdef.vmvault");
        for day in 1..=13 {
            std::fs::write(dir.join(name(day)), "{}").unwrap();
        }
        // Lookalikes and unrelated entries must never be touched
        let untouched = [
            "vaultmerge-presync-backup-notes.json",
            "vaultmerge-presync-backup-20260101-120000.json.bak",
            "my-export.json",
            "vaultmerge-presync-backup-20260101-120000.json",
            "manual.vmvault",
        ];
        for f in untouched {
            std::fs::write(dir.join(f), "keep").unwrap();
        }
        std::fs::create_dir(dir.join(format!("{PRESYNC_BACKUP_PREFIX}20250101-000000000000000-0123456789abcdef0123456789abcdef.vmvault")))
            .unwrap();
        // A symlink with a matching (old) name must be skipped, and its target left intact
        let outside = std::env::temp_dir().join(format!("vaultmerge_outside_{}", Uuid::new_v4()));
        std::fs::write(&outside, "user data").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            &outside,
            dir.join(format!("{PRESYNC_BACKUP_PREFIX}20240101-000000000000000-0123456789abcdef0123456789abcdef.vmvault")),
        )
        .unwrap();

        // Protected file is the OLDEST name (simulates a clock that went backwards)
        let protect = dir.join(name(1));
        let removed = prune_presync_backups(&dir, PRESYNC_BACKUP_KEEP, &protect).unwrap();
        assert_eq!(removed, 3);

        let mut remaining: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|n| is_presync_backup_name(n))
            .collect();
        remaining.sort();
        // The protected (just-written) file counts toward the 10: it + 9 newest others remain
        assert!(remaining.contains(&name(1)));
        assert!((2..=4).all(|d| !remaining.contains(&name(d))));
        assert!((5..=13).all(|d| remaining.contains(&name(d))));
        assert!(dir
            .join(format!("{PRESYNC_BACKUP_PREFIX}20250101-000000000000000-0123456789abcdef0123456789abcdef.vmvault"))
            .is_dir());
        for f in untouched {
            assert!(dir.join(f).exists(), "{f} must not be deleted");
        }
        #[cfg(unix)]
        assert!(dir
            .join(format!("{PRESYNC_BACKUP_PREFIX}20240101-000000000000000-0123456789abcdef0123456789abcdef.vmvault"))
            .symlink_metadata()
            .is_ok());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "user data");
        std::fs::remove_file(&outside).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn bw_items_json(items: &[(&str, &str)]) -> String {
        let items: Vec<serde_json::Value> = items
            .iter()
            .map(|(id, pw)| {
                serde_json::json!({
                    "id": id, "type": 1, "name": format!("Item {id}"),
                    "login": { "uris": [{ "uri": format!("https://{id}.example.com") }],
                               "username": "alice", "password": pw }
                })
            })
            .collect();
        serde_json::json!({ "encrypted": false, "items": items }).to_string()
    }

    fn set_baseline(conn: &mut BitwardenConnection, parsed: &ParsedVaultFile) {
        conn.baseline_ciphers.clear();
        for l in &parsed.logins {
            let sid = l.original_id.clone().unwrap();
            conn.baseline_ciphers.insert(
                sid.clone(),
                ServerCipherBaseline {
                    server_id: sid,
                    revision_date: None,
                    login: l.clone(),
                    missing_uri_checksum: false,
                },
            );
        }
    }

    #[test]
    fn test_checksum_repair_uses_server_baseline_not_local_edits() {
        let (mut conn, parsed) = conn_with_server_items(2);
        conn.baseline_ciphers
            .get_mut("srv-0")
            .unwrap()
            .missing_uri_checksum = true;
        let mut session = VaultSession::new();
        session.add_parsed_file(parsed);
        // Un-reviewed local edit must not be pushed by the repair
        session.logins[0].password = SecretString::from("LocalEdit!999");

        let repairs = collect_checksum_repairs(&conn);
        assert_eq!(repairs.len(), 1);
        assert_eq!(repairs[0].0, "srv-0");
        assert_eq!(repairs[0].1.password.as_str(), "Pass!0");
    }

    #[test]
    fn test_duplicate_server_refs_block_writeback_plan() {
        let (conn, parsed) = conn_with_server_items(3);
        let mut session = VaultSession::new();
        session.add_parsed_file(parsed);
        // Same account's JSON export imported as a file: same server ids as the cloud items
        let export = bw_items_json(&[("srv-1", "Pass!1")]);
        session.add_parsed_file(
            parse_bitwarden_json_str(&export, "s-file", "export.json", false).unwrap(),
        );

        let plan = compute_sync_diff(&conn, &session);
        assert!(plan.has_changes);
        assert_eq!(plan.duplicate_server_refs.len(), 1);
        assert_eq!(plan.duplicate_server_refs[0].server_id, "srv-1");
        assert_eq!(plan.duplicate_server_refs[0].local_items.len(), 2);
    }

    #[test]
    fn test_reconnect_reconciles_previous_pull_without_losing_local_work() {
        let account_conn = |source: &str| {
            let mut c = empty_test_conn(make_test_sym_key());
            c.user_id = Some("user-1".to_string());
            c.source_id = Some(source.to_string());
            c
        };
        let parse_cloud = |json: &str, source: &str, conn: &BitwardenConnection| {
            let mut p = parse_bitwarden_json_str(json, source, "cloud", true).unwrap();
            p.source.cloud_account = Some(cloud_account_key(conn));
            p
        };

        // First connection pulled A, B, C; B was then edited locally; the user disconnected.
        let old_conn = account_conn("s-old");
        let mut session = VaultSession::new();
        session.add_parsed_file(parse_cloud(
            &bw_items_json(&[("A", "PassA!1"), ("B", "PassB!1"), ("C", "PassC!1")]),
            "s-old",
            &old_conn,
        ));
        let b_local = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("B"))
            .unwrap()
            .id
            .clone();
        session
            .logins
            .iter_mut()
            .find(|l| l.id == b_local)
            .unwrap()
            .password = SecretString::from("Edited!B");

        // Re-login: server now has A, B (unchanged server-side), D (new); C was deleted elsewhere.
        let mut new_conn = account_conn("s-new");
        let fresh = parse_cloud(
            &bw_items_json(&[("A", "PassA!1"), ("B", "PassB!1"), ("D", "PassD!1")]),
            "s-new",
            &new_conn,
        );
        set_baseline(&mut new_conn, &fresh);
        session.add_parsed_file(fresh);

        let kept = reconcile_previous_cloud_source(&new_conn, &mut session);
        assert_eq!(kept, 2); // edited B + C (gone from server)

        let ids: Vec<(&str, &str)> = session
            .logins
            .iter()
            .map(|l| (l.original_id.as_deref().unwrap(), l.password.as_str()))
            .collect();
        assert_eq!(ids.len(), 4);
        assert!(ids.contains(&("A", "PassA!1")));
        assert!(ids.contains(&("B", "Edited!B"))); // local edit kept, fresh copy dropped
        assert!(ids.contains(&("C", "PassC!1")));
        assert!(ids.contains(&("D", "PassD!1")));
        assert!(session.logins.iter().all(|l| l.source_id == "s-new"));
        assert_eq!(session.sources.len(), 1);

        let plan = compute_sync_diff(&new_conn, &session);
        assert!(plan.duplicate_server_refs.is_empty());
        assert_eq!(plan.updates.len(), 1);
        assert_eq!(plan.creates.len(), 1);
        assert!(plan.creates[0].changes[0].starts_with("云端已不存在"));
        // Both kept items are protected by the re-pull guard
        assert_eq!(plan.pending_local_changes, 2);
        assert_eq!(pending_server_change_count(&new_conn, &session), 2);
    }
}
