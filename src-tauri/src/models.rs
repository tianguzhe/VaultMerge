use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Recursively zeroizes all string values inside an arbitrary JSON value.
pub fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

/// Owns a parsed JSON tree that holds plaintext secrets and wipes every string in it on drop,
/// including when parsing bails out early through `?`.
pub struct ZeroizeJsonOnDrop(pub Value);

impl Drop for ZeroizeJsonOnDrop {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

pub fn zeroize_json_map(map: &mut Map<String, Value>) {
    for (_, v) in map.iter_mut() {
        zeroize_json_value(v);
    }
}

/// Sensitive string wiped from memory on drop and redacted in Debug output.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn char_len(&self) -> usize {
        self.0.chars().count()
    }

    /// Produces a masked preview that never exposes full short passwords.
    pub fn masked_password(&self) -> String {
        let len = self.char_len();
        if len == 0 {
            return "（无密码）".to_string();
        }
        if len <= 3 {
            return format!("{} ({}位)", "•".repeat(len), len);
        }
        let first = self.0.chars().next().unwrap_or('*');
        let last = self.0.chars().last().unwrap_or('*');
        format!("{first}••••{last} ({len}位)")
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    BitwardenJson,
    AppleCsv,
    OnePasswordCsv,
    OnePassword1Pux,
}

impl SourceKind {
    pub fn display_name(&self) -> &'static str {
        match self {
            SourceKind::BitwardenJson => "Bitwarden JSON",
            SourceKind::AppleCsv => "Apple 密码 CSV",
            SourceKind::OnePasswordCsv => "1Password CSV",
            SourceKind::OnePassword1Pux => "1Password .1pux",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSource {
    pub id: String,
    pub label: String,
    pub file_name: String,
    pub kind: SourceKind,
    pub is_primary: bool,
    pub imported_at: String,
    pub login_count: usize,
    pub non_login_count: usize,
    /// `<server_url>|<account id>` for sources pulled from a Bitwarden/Vaultwarden account; used
    /// to recognise the same account's earlier pull after a disconnect + re-login. Backend-only.
    #[serde(skip)]
    pub cloud_account: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LoginUri {
    pub uri: String,
    pub match_type: Option<Value>,
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct CustomField {
    pub name: Option<String>,
    pub value: Option<SecretString>,
    pub field_type: u8,
    pub linked_id: Option<u32>,
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct PasskeyCredential {
    pub credential_id: String,
    pub key_type: Option<String>,
    pub key_algorithm: Option<String>,
    pub key_curve: Option<String>,
    pub key_value: Option<SecretString>,
    pub rp_id: Option<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub counter: Option<String>,
    pub rp_name: Option<String>,
    pub user_display_name: Option<String>,
    pub discoverable: Option<String>,
    pub creation_date: Option<String>,
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct PasswordHistoryEntry {
    pub last_used_date: String,
    pub password: SecretString,
}

#[derive(Debug, Clone)]
pub struct FolderRecord {
    pub id: String,
    pub name: String,
    pub source_id: String,
}

/// Preserved verbatim Bitwarden non-login items (Notes, Cards, Identities, etc.).
#[derive(Debug, Clone)]
pub struct NonLoginItem {
    pub id: String,
    pub source_id: String,
    pub item_type: u8,
    pub name: String,
    pub folder_name: Option<String>,
    pub raw: Value,
}

impl Drop for NonLoginItem {
    fn drop(&mut self) {
        self.name.zeroize();
        zeroize_json_value(&mut self.raw);
    }
}

/// Internal login record stored strictly in Rust backend memory.
#[derive(Debug, Clone)]
pub struct VaultLoginItem {
    pub id: String,
    pub original_id: Option<String>,
    pub source_id: String,
    pub source_kind: SourceKind,
    pub is_from_primary: bool,
    pub name: String,
    pub site_key: String,
    pub site_display: String,
    pub username: String,
    pub normalized_username: String,
    pub password: SecretString,
    pub totp: Option<SecretString>,
    pub normalized_totp_secret: Option<SecretString>,
    pub uris: Vec<LoginUri>,
    pub notes: Option<SecretString>,
    pub folder_id: Option<String>,
    pub folder_name: Option<String>,
    pub favorite: bool,
    pub reprompt: Option<u8>,
    pub organization_id: Option<String>,
    pub collection_ids: Option<Vec<String>>,
    pub fields: Vec<CustomField>,
    pub fido2_credentials: Vec<PasskeyCredential>,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub creation_date: Option<String>,
    pub revision_date: Option<String>,
    pub raw_extra: Map<String, Value>,
    pub raw_login_extra: Map<String, Value>,
}

impl Drop for VaultLoginItem {
    fn drop(&mut self) {
        zeroize_json_map(&mut self.raw_extra);
        zeroize_json_map(&mut self.raw_login_extra);
    }
}

// ============================================================================
// Masked DTOs safe to serialize across IPC to WebView
// ============================================================================

/// Non-sensitive Passkey public metadata safe to display in WebView (NEVER includes `keyValue`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeySummaryDto {
    pub credential_id_short: String,
    pub credential_fingerprint: String,
    pub rp_id: Option<String>,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub creation_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaskedItemDto {
    pub pin_key: Option<String>,
    pub id: String,
    pub source_id: String,
    pub source_label: String,
    pub source_kind: SourceKind,
    pub is_from_primary: bool,
    pub name: String,
    pub site_key: String,
    pub site_display: String,
    pub username: String,
    pub masked_password: String,
    pub password_fingerprint: Option<String>,
    pub password_length: usize,
    pub has_password: bool,
    pub has_totp: bool,
    pub passkey_count: usize,
    pub passkeys: Vec<PasskeySummaryDto>,
    pub has_notes: bool,
    pub notes_length: usize,
    pub custom_field_count: usize,
    pub uris: Vec<String>,
    pub folder_name: Option<String>,
    pub favorite: bool,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub password_revision_date: Option<String>,
    pub strength_score: Option<u8>,
    pub is_organization_item: bool,
}

/// Returned ONLY on explicit user click ("Reveal") for a single item ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevealedSecretDto {
    pub id: String,
    pub password: String,
    pub totp: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactDuplicateGroupDto {
    pub group_id: String,
    pub site_key: String,
    pub site_display: String,
    pub username: String,
    pub recommended_winner_id: String,
    /// IDs into `VaultSnapshotDto::items` (each item is serialized once per snapshot).
    pub item_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    PasswordDiff,
    UsernameAlias,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictGroupDto {
    pub group_id: String,
    pub conflict_kind: ConflictKind,
    pub site_key: String,
    pub site_display: String,
    pub username: String,
    /// IDs into `VaultSnapshotDto::items` (each item is serialized once per snapshot).
    pub item_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteClusterDto {
    pub site_key: String,
    pub site_display: String,
    pub account_count: usize,
    pub unique_usernames: usize,
    pub has_conflicts: bool,
    /// IDs into `VaultSnapshotDto::items` (each item is serialized once per snapshot).
    pub item_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReuseGroupDto {
    pub reuse_group_id: String,
    pub masked_password: String,
    pub password_length: usize,
    pub strength_score: u8,
    pub site_count: usize,
    /// IDs into `VaultSnapshotDto::items` (each item is serialized once per snapshot).
    pub item_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeakPasswordDto {
    pub item_id: String,
    pub score: u8,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachedPasswordDto {
    pub item_id: String,
    pub breach_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsecuredSiteDto {
    pub item_id: String,
    pub http_uris: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Missing2faItemDto {
    pub item_id: String,
    pub supports_2fa: bool,
    pub supports_passkey: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditDto {
    pub security_score: u8,
    pub reuse_groups: Vec<ReuseGroupDto>,
    pub reused_item_count: usize,
    pub weak_items: Vec<WeakPasswordDto>,
    pub no_2fa_high_risk_count: usize,
    pub breached_items: Vec<BreachedPasswordDto>,
    pub breach_checked_at: Option<String>,
    pub checked_unique_passwords: usize,
    pub unchecked_password_count: usize,
    pub unsecured_items: Vec<UnsecuredSiteDto>,
    pub missing_2fa_items: Vec<Missing2faItemDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSnapshotDto {
    pub sources: Vec<ImportSource>,
    /// Every masked login exactly once. Groups and audit lists reference these by ID: embedding
    /// full copies made a 2000-item snapshot ~1.2 MB, re-sent over IPC after every action.
    pub items: Vec<MaskedItemDto>,
    pub total_login_items: usize,
    pub non_login_count: usize,
    pub exact_duplicate_groups: Vec<ExactDuplicateGroupDto>,
    pub auto_mergeable_redundant_count: usize,
    pub conflict_groups: Vec<ConflictGroupDto>,
    pub site_clusters: Vec<SiteClusterDto>,
    pub audit: SecurityAuditDto,
    pub can_undo: bool,
    pub undo_depth: usize,
    pub resolved_merges_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportSummaryDto {
    pub output_path: String,
    pub exported_logins: usize,
    pub exported_non_logins: usize,
    pub exported_folders: usize,
    pub permissions_restricted: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictMergeSelectionDto {
    #[serde(default)]
    pub included_item_ids: Vec<String>,
    pub base_item_id: String,
    pub name_from_id: String,
    pub username_from_id: String,
    pub password_from_id: String,
    pub totp_from_id: Option<String>,
    pub merge_metadata: bool,
}

#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct UpdateItemPatchDto {
    pub name: String,
    pub username: String,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub notes: Option<String>,
    pub uris: Vec<String>,
    pub folder_name: Option<String>,
    pub favorite: bool,
    #[serde(default)]
    pub remove_passkey_fingerprints: Vec<String>,
}

impl fmt::Debug for UpdateItemPatchDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateItemPatchDto")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("totp", &"[REDACTED]")
            .field("notes", &"[REDACTED]")
            .field("uris_len", &self.uris.len())
            .field("folder_name", &self.folder_name)
            .field("favorite", &self.favorite)
            .finish()
    }
}
