use crate::breach;
use crate::models::{
    BreachedPasswordDto, ConflictGroupDto, ConflictKind, ConflictMergeSelectionDto, CustomField,
    ExactDuplicateGroupDto, FolderRecord, ImportSource, LoginUri, MaskedItemDto,
    Missing2faItemDto, NonLoginItem, PasskeySummaryDto, PasswordHistoryEntry, RevealedSecretDto,
    ReuseGroupDto, SecretString, SecurityAuditDto, SiteClusterDto, SourceKind, UnsecuredSiteDto,
    UpdateItemPatchDto, VaultLoginItem, VaultSnapshotDto, WeakPasswordDto,
};
use crate::normalize::{
    canonical_uri_key, normalize_site, normalize_totp_secret, normalize_username,
};
use crate::parsers::ParsedVaultFile;
use crate::totp_import::{
    self, ParsedTotpBatch, TotpImportActionKind, TotpImportApplySummaryDto, TotpImportDecisionDto,
    TotpImportPreviewDto,
};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistorySummary {
    pub token: String,
    pub last_used_date: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchOrganizeEdit {
    pub id: String,
    pub old_folder: Option<String>,
    pub old_favorite: bool,
    pub old_revision: Option<String>,
    pub folder: String,
    pub favorite: bool,
}

const MAX_UNDO_DEPTH: usize = 30;

#[derive(Clone)]
struct SessionCheckpoint {
    logins: Vec<VaultLoginItem>,
    kept_separate_groups: HashSet<String>,
    resolved_merges_count: usize,
}

pub struct VaultSession {
    session_salt: [u8; 32],
    session_epoch: u64,
    pub sources: Vec<ImportSource>,
    pub folders: Vec<FolderRecord>,
    pub logins: Vec<VaultLoginItem>,
    pub non_logins: Vec<NonLoginItem>,
    kept_separate_groups: HashSet<String>,
    undo_stack: Vec<SessionCheckpoint>,
    resolved_merges_count: usize,
    breach_counts_by_token: HashMap<String, u64>,
    breach_checked_tokens: HashSet<String>,
    breach_checked_at: Option<String>,
    checked_unique_passwords: usize,
    pending_totp_batch: Option<ParsedTotpBatch>,
    /// zxcvbn costs ~0.5 ms per password in release and `build_snapshot` runs after every user
    /// action, so a 2000-item vault took ~1 s per click. Results are memoized here, keyed by a
    /// session-salted hash of (password + zxcvbn user inputs) so no plaintext is retained.
    /// `RefCell` because `build_snapshot` takes `&self`; access is serialized by the outer Mutex.
    password_eval_cache: RefCell<HashMap<String, PasswordEval>>,
}

impl Default for VaultSession {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.session_salt.zeroize();
    }
}

impl VaultSession {
    pub fn new() -> Self {
        Self {
            session_salt: generate_session_salt(),
            session_epoch: 0,
            sources: Vec::new(),
            folders: Vec::new(),
            logins: Vec::new(),
            non_logins: Vec::new(),
            kept_separate_groups: HashSet::new(),
            undo_stack: Vec::new(),
            resolved_merges_count: 0,
            breach_counts_by_token: HashMap::new(),
            breach_checked_tokens: HashSet::new(),
            breach_checked_at: None,
            checked_unique_passwords: 0,
            pending_totp_batch: None,
            password_eval_cache: RefCell::new(HashMap::new()),
        }
    }

    /// Wipes all vault data from memory and rotates the per-session salt.
    pub fn clear(&mut self) {
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.sources.clear();
        self.folders.clear();
        self.logins.clear();
        self.non_logins.clear();
        self.kept_separate_groups.clear();
        self.undo_stack.clear();
        self.resolved_merges_count = 0;
        self.breach_counts_by_token.clear();
        self.breach_checked_tokens.clear();
        self.breach_checked_at = None;
        self.checked_unique_passwords = 0;
        self.pending_totp_batch = None;
        self.password_eval_cache.get_mut().clear();
        self.session_salt.zeroize();
        self.session_salt = generate_session_salt();
    }

    /// Stages a parsed `otpauth://` TOTP batch in Rust backend memory and returns a masked preview.
    pub fn stage_totp_batch(&mut self, batch: ParsedTotpBatch) -> TotpImportPreviewDto {
        self.pending_totp_batch = Some(batch);
        self.build_totp_import_preview()
            .expect("pending_totp_batch was just set")
    }

    /// Builds a fresh masked preview for the currently staged TOTP batch against latest logins.
    pub fn build_totp_import_preview(&self) -> Option<TotpImportPreviewDto> {
        let batch = self.pending_totp_batch.as_ref()?;
        Some(totp_import::build_totp_preview(
            &batch.source_label,
            batch.total_lines,
            batch.skipped_duplicates,
            batch.skipped_unsupported,
            batch.invalid_lines,
            &batch.entries,
            &self.logins,
        ))
    }

    /// Drops any staged pending TOTP batch (zeroizing all `SecretString` URIs & secrets).
    pub fn clear_pending_totp_batch(&mut self) {
        self.pending_totp_batch = None;
    }

    /// Atomically applies user decisions for the staged TOTP batch under a single undo checkpoint.
    /// Existing TOTP secrets are never silently lost (overwrites archive old secret to `备用 TOTP`).
    pub fn apply_totp_imports(
        &mut self,
        decisions: Vec<TotpImportDecisionDto>,
    ) -> Result<TotpImportApplySummaryDto, String> {
        let Some(batch) = self.pending_totp_batch.take() else {
            return Err("当前没有待应用的 TOTP 导入批次".to_string());
        };

        let entry_by_id: HashMap<&str, &totp_import::PendingTotpImport> = batch
            .entries
            .iter()
            .map(|e| (e.id.as_str(), e))
            .collect();

        // Check whether any non-skip action will actually mutate the vault before pushing undo
        let mut will_mutate = false;
        for d in &decisions {
            if d.action != TotpImportActionKind::Skip && entry_by_id.contains_key(d.import_id.as_str())
            {
                will_mutate = true;
                break;
            }
        }
        if will_mutate {
            self.push_checkpoint();
        }

        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut summary = TotpImportApplySummaryDto {
            attached_count: 0,
            backup_added_count: 0,
            overwritten_count: 0,
            created_count: 0,
            skipped_count: 0,
        };

        let mut new_items: Vec<VaultLoginItem> = Vec::new();
        let mut new_source_id: Option<String> = None;
        let mut processed_ids: HashSet<String> = HashSet::new();

        for d in decisions {
            if !processed_ids.insert(d.import_id.clone()) {
                continue;
            }
            let Some(entry) = entry_by_id.get(d.import_id.as_str()).copied() else {
                continue;
            };

            match d.action {
                TotpImportActionKind::Skip => {
                    summary.skipped_count += 1;
                }
                TotpImportActionKind::Attach
                | TotpImportActionKind::AttachBackup
                | TotpImportActionKind::AttachOverwrite => {
                    let Some(target_id) = d.target_item_id.as_deref() else {
                        summary.skipped_count += 1;
                        continue;
                    };
                    let Some(item) = self.logins.iter_mut().find(|l| l.id == target_id) else {
                        summary.skipped_count += 1;
                        continue;
                    };

                    let same_secret = item
                        .normalized_totp_secret
                        .as_ref()
                        .is_some_and(|s| s.as_str() == entry.normalized_secret.as_str());

                    if item.totp.is_none() {
                        item.totp = Some(entry.raw_uri.clone());
                        item.normalized_totp_secret = Some(entry.normalized_secret.clone());
                        item.revision_date = Some(now_iso.clone());
                        summary.attached_count += 1;
                    } else if same_secret {
                        // Upgrade bare Base32 to full otpauth:// URI if applicable
                        let cur_is_otpauth = item
                            .totp
                            .as_ref()
                            .is_some_and(|t| t.as_str().to_ascii_lowercase().starts_with("otpauth://"));
                        if !cur_is_otpauth {
                            item.totp = Some(entry.raw_uri.clone());
                            item.revision_date = Some(now_iso.clone());
                            summary.attached_count += 1;
                        } else {
                            summary.skipped_count += 1;
                        }
                    } else if d.action == TotpImportActionKind::AttachOverwrite {
                        // Archive previous TOTP into hidden custom field "备用 TOTP" before replacing
                        if let Some(prev_totp) = item.totp.clone() {
                            append_backup_totp_field(item, prev_totp);
                        }
                        item.totp = Some(entry.raw_uri.clone());
                        item.normalized_totp_secret = Some(entry.normalized_secret.clone());
                        item.revision_date = Some(now_iso.clone());
                        summary.overwritten_count += 1;
                    } else {
                        // AttachBackup (or Attach when target already has a differing TOTP): safe non-destructive backup
                        append_backup_totp_field(item, entry.raw_uri.clone());
                        item.revision_date = Some(now_iso.clone());
                        summary.backup_added_count += 1;
                    }
                }
                TotpImportActionKind::CreateNew => {
                    let sid = new_source_id
                        .get_or_insert_with(|| Uuid::new_v4().to_string())
                        .clone();
                    let name = if !entry.issuer.is_empty() {
                        entry.issuer.clone()
                    } else if !entry.account.is_empty() {
                        entry.account.clone()
                    } else {
                        "未命名 2FA 条目".to_string()
                    };
                    let uris = entry
                        .inferred_domains
                        .first()
                        .map(|d| {
                            vec![LoginUri {
                                uri: format!("https://{d}"),
                                match_type: None,
                                extra: serde_json::Map::new(),
                            }]
                        })
                        .unwrap_or_default();
                    let (site_key, site_display) = normalize_site(&uris, &name);
                    let username = entry.account.clone();
                    let normalized_username = normalize_username(&username);

                    new_items.push(VaultLoginItem {
                        id: Uuid::new_v4().to_string(),
                        original_id: None,
                        source_id: sid,
                        source_kind: SourceKind::BitwardenJson,
                        is_from_primary: false,
                        name,
                        site_key,
                        site_display,
                        username,
                        normalized_username,
                        password: SecretString::from(String::new()),
                        totp: Some(entry.raw_uri.clone()),
                        normalized_totp_secret: Some(entry.normalized_secret.clone()),
                        uris,
                        notes: None,
                        folder_id: None,
                        folder_name: None,
                        favorite: false,
                        reprompt: None,
                        organization_id: None,
                        collection_ids: None,
                        fields: Vec::new(),
                        fido2_credentials: Vec::new(),
                        password_history: Vec::new(),
                        creation_date: Some(now_iso.clone()),
                        revision_date: Some(now_iso.clone()),
                        raw_extra: serde_json::Map::new(),
                        raw_login_extra: serde_json::Map::new(),
                    });
                    summary.created_count += 1;
                }
            }
        }

        if let (Some(sid), false) = (new_source_id, new_items.is_empty()) {
            let count = new_items.len();
            self.sources.push(ImportSource {
                id: sid,
                label: format!("TOTP 批量导入 · {}", batch.source_label),
                file_name: batch.source_label,
                kind: SourceKind::BitwardenJson,
                is_primary: false,
                imported_at: now_iso,
                login_count: count,
                non_login_count: 0,
                cloud_account: None,
            });
            self.logins.extend(new_items);
        }

        Ok(summary)
    }

    /// Builds deduplicated `(salted_token, sha1_upper_hex)` candidates for HIBP k-Anonymity check,
    /// returning `(session_epoch, candidates)` so stale in-flight scans are ignored after `clear()`.
    pub fn collect_hibp_candidates(&self) -> (u64, Vec<(String, SecretString)>) {
        let mut seen: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for item in &self.logins {
            if item.password.is_empty() {
                continue;
            }
            let token = self.salted_password_token(item.password.as_str());
            if seen.insert(token.clone()) {
                let sha1_hex = breach::sha1_upper_hex(item.password.as_str().as_bytes());
                out.push((token, sha1_hex));
            }
        }
        (self.session_epoch, out)
    }

    /// Stores HIBP breach counts keyed by per-session salted password token, ignoring stale
    /// scans whose `session_epoch` no longer matches (e.g. session was cleared mid-flight).
    pub fn apply_breach_results(
        &mut self,
        epoch: u64,
        breached_by_token: HashMap<String, u64>,
        checked_tokens: HashSet<String>,
    ) -> bool {
        if self.session_epoch != epoch {
            return false;
        }
        self.checked_unique_passwords = checked_tokens.len();
        self.breach_checked_tokens = checked_tokens;
        self.breach_counts_by_token = breached_by_token;
        self.breach_checked_at = Some(Utc::now().to_rfc3339());
        true
    }

    pub fn add_parsed_file(&mut self, parsed: ParsedVaultFile) {
        if parsed.source.is_primary {
            for s in &mut self.sources {
                s.is_primary = false;
            }
            for item in &mut self.logins {
                item.is_from_primary = false;
            }
        }
        self.sources.push(parsed.source);
        self.folders.extend(parsed.folders);
        self.logins.extend(parsed.logins);
        self.non_logins.extend(parsed.non_logins);
    }

    pub fn remove_source(&mut self, source_id: &str) -> bool {
        let before = self.sources.len();
        self.sources.retain(|s| s.id != source_id);
        if self.sources.len() == before {
            return false;
        }
        self.folders.retain(|f| f.source_id != source_id);
        self.logins.retain(|l| l.source_id != source_id);
        self.non_logins.retain(|n| n.source_id != source_id);
        self.undo_stack.clear();
        if self.logins.is_empty() {
            self.breach_counts_by_token.clear();
            self.breach_checked_tokens.clear();
            self.breach_checked_at = None;
            self.checked_unique_passwords = 0;
        }
        true
    }

    pub fn reveal_item_secret(&self, item_id: &str, for_edit: bool) -> Option<RevealedSecretDto> {
        let item = self.logins.iter().find(|l| l.id == item_id)?;
        Some(RevealedSecretDto {
            id: item.id.clone(),
            password: item.password.as_str().to_string(),
            totp: item.totp.as_ref().filter(|_| for_edit).map(|t| t.as_str().to_string()),
            notes: item.notes.as_ref().map(|n| n.as_str().to_string()),
        })
    }

    fn history_token(&self, item_id: &str, index: usize, entry: &PasswordHistoryEntry) -> String {
        let mut hash = Sha256::new();
        hash.update(self.session_salt);
        hash.update(b"history");
        hash.update(item_id.as_bytes());
        hash.update(index.to_be_bytes());
        hash.update(entry.password.as_str().as_bytes());
        hex_encode(&hash.finalize())
    }

    pub fn history_summaries(&self, item_id: &str) -> Result<Vec<HistorySummary>, String> {
        let item = self.logins.iter().find(|l| l.id == item_id).ok_or("未找到该条目")?;
        let mut entries: Vec<_> = item.password_history.iter().enumerate()
            .filter(|(_, entry)| !entry.password.is_empty())
            .map(|(index, entry)| {
                let date = chrono::DateTime::parse_from_rfc3339(&entry.last_used_date).ok();
                let summary = HistorySummary {
                    token: self.history_token(item_id, index, entry),
                    last_used_date: date.map(|d| d.to_rfc3339()),
                };
                (date, summary)
            })
            .collect();
        entries.sort_by_key(|(date, _)| std::cmp::Reverse(*date));
        Ok(entries.into_iter().map(|(_, summary)| summary).collect())
    }

    pub fn history_password(&self, item_id: &str, token: &str) -> Result<SecretString, String> {
        self.logins.iter().find(|l| l.id == item_id)
            .and_then(|item| item.password_history.iter().enumerate()
                .find(|(i, entry)| !entry.password.is_empty() && self.history_token(item_id, *i, entry) == token))
            .map(|(_, entry)| entry.password.clone())
            .ok_or_else(|| "历史记录已变更，请重新打开条目".into())
    }

    pub fn get_item_password(&self, item_id: &str) -> Option<SecretString> {
        self.logins
            .iter()
            .find(|l| l.id == item_id)
            .map(|l| l.password.clone())
    }

    fn push_checkpoint(&mut self) {
        if self.undo_stack.len() >= MAX_UNDO_DEPTH {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(SessionCheckpoint {
            logins: self.logins.clone(),
            kept_separate_groups: self.kept_separate_groups.clone(),
            resolved_merges_count: self.resolved_merges_count,
        });
    }

    /// Deletes a single login item by ID, pushing an undo checkpoint first.
    pub fn delete_item(&mut self, item_id: &str) -> Result<String, String> {
        let Some(pos) = self.logins.iter().position(|l| l.id == item_id) else {
            return Err("未找到要删除的条目".to_string());
        };
        self.push_checkpoint();
        let removed = self.logins.remove(pos);
        Ok(removed.name.clone())
    }

    /// Atomically deletes multiple login items (e.g. an entire expired site cluster) under a
    /// single undo checkpoint.
    pub fn delete_items(&mut self, item_ids: &[String]) -> Result<usize, String> {
        if item_ids.is_empty() {
            return Err("未指定要删除的条目".to_string());
        }
        let wanted: HashSet<&str> = item_ids.iter().map(String::as_str).collect();
        let count = self
            .logins
            .iter()
            .filter(|l| wanted.contains(l.id.as_str()))
            .count();
        if count == 0 {
            return Err("未找到匹配的条目".to_string());
        }
        self.push_checkpoint();
        self.logins.retain(|l| !wanted.contains(l.id.as_str()));
        Ok(count)
    }

    /// Validate the entire preview before touching either the vault or its undo stack.
    pub fn organize_items(&mut self, edits: Vec<BatchOrganizeEdit>) -> Result<usize, String> {
        let positions: HashMap<_, _> = self.logins.iter().enumerate()
            .map(|(i, item)| (item.id.as_str(), i)).collect();
        let mut seen = HashSet::new();
        let mut changes = Vec::new();
        for edit in edits {
            let &index = positions.get(edit.id.as_str()).ok_or("条目已移除，请重新选择")?;
            let item = &self.logins[index];
            if !seen.insert(index) || item.folder_name != edit.old_folder
                || item.favorite != edit.old_favorite || item.revision_date != edit.old_revision
            {
                return Err("预览已过期或条目重复，请重新选择".into());
            }
            let folder = if edit.folder.is_empty() { None } else { Some(edit.folder) };
            if folder != item.folder_name && folder.as_deref().is_some_and(|name| {
                name.trim() != name || name.chars().any(char::is_control)
            }) {
                return Err("文件夹名称含有首尾空格或控制字符".into());
            }
            if folder != item.folder_name || edit.favorite != item.favorite {
                changes.push((index, folder, edit.favorite));
            }
        }
        let count = changes.len();
        if count == 0 {
            return Ok(0);
        }
        self.push_checkpoint();
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        for (index, folder, favorite) in changes {
            let item = &mut self.logins[index];
            if item.folder_name != folder {
                item.folder_id = None;
                item.folder_name = folder;
            }
            item.favorite = favorite;
            item.revision_date = Some(now.clone());
        }
        Ok(count)
    }

    fn replace_password(item: &mut VaultLoginItem, new_pwd: SecretString) {
        let old_pwd = item.password.clone();
        let pwd_changed = old_pwd.as_str() != new_pwd.as_str();
        if !old_pwd.is_empty() && pwd_changed {
            // Retire the previous password now, even if it was used earlier in a rotation.
            item.password_history.retain(|h| h.password.as_str() != old_pwd.as_str());
            item.password_history.insert(0, PasswordHistoryEntry {
                last_used_date: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                password: old_pwd,
            });
            normalize_password_history(item);
        }
        if pwd_changed && !new_pwd.is_empty() {
            item.raw_login_extra.insert(
                "passwordRevisionDate".to_string(),
                serde_json::Value::String(
                    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                ),
            );
        }
        item.password = new_pwd;
    }

    pub(crate) fn restore_field(&mut self, index: usize, old: &VaultLoginItem, field: crate::versions::Field) {
        use crate::versions::Field;
        self.push_checkpoint();
        let item = &mut self.logins[index];
        match field {
            Field::Password => Self::replace_password(item, old.password.clone()),
            Field::Totp => {
                item.totp = old.totp.clone();
                item.normalized_totp_secret = old.normalized_totp_secret.clone();
            }
            Field::Username => {
                item.username = old.username.clone();
                item.normalized_username = old.normalized_username.clone();
            }
            Field::Notes => item.notes = old.notes.clone(),
            Field::Folder => {
                item.folder_name = old.folder_name.clone();
                item.folder_id = None;
            }
            Field::Favorite => item.favorite = old.favorite,
        }
        item.revision_date = Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    }

    /// Updates a single login item by ID, pushing an undo checkpoint first.
    /// Recomputes normalized site/username/TOTP and archives replaced non-empty passwords.
    pub fn update_item(
        &mut self,
        item_id: &str,
        mut patch: UpdateItemPatchDto,
    ) -> Result<String, String> {
        let Some(pos) = self.logins.iter().position(|l| l.id == item_id) else {
            return Err("未找到要编辑的条目".to_string());
        };

        self.push_checkpoint();
        let item = &mut self.logins[pos];

        item.name = patch.name.trim().to_string();
        if item.name.is_empty() {
            item.name = "未命名条目".to_string();
        }

        item.username = patch.username.trim().to_string();
        item.normalized_username = normalize_username(&item.username);

        if let Some(new_pwd) = patch.password.take() {
            Self::replace_password(item, SecretString::from(new_pwd));
        }

        if let Some(new_totp) = patch.totp.take() {
            let trimmed = new_totp.trim();
            if trimmed.is_empty() {
                item.totp = None;
                item.normalized_totp_secret = None;
            } else {
                item.normalized_totp_secret =
                    normalize_totp_secret(trimmed).map(SecretString::from);
                item.totp = Some(SecretString::from(trimmed));
            }
        }

        if let Some(new_notes) = patch.notes.take() {
            let trimmed = new_notes.trim();
            if trimmed.is_empty() {
                item.notes = None;
            } else {
                item.notes = Some(SecretString::from(trimmed));
            }
        }

        // Preserve existing match_type/extra for URIs that stayed in the list
        let existing_uris = std::mem::take(&mut item.uris);
        let mut new_uris = Vec::new();
        let mut seen_keys = HashSet::new();
        for raw_u in &patch.uris {
            let trimmed = raw_u.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = canonical_uri_key(trimmed);
            if !seen_keys.insert(key.clone()) {
                continue;
            }
            if let Some(prev) = existing_uris
                .iter()
                .find(|u| canonical_uri_key(&u.uri) == key)
            {
                let mut cloned = prev.clone();
                cloned.uri = trimmed.to_string();
                new_uris.push(cloned);
            } else {
                new_uris.push(LoginUri {
                    uri: trimmed.to_string(),
                    match_type: None,
                    extra: serde_json::Map::new(),
                });
            }
        }
        item.uris = new_uris;

        let new_folder = patch
            .folder_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if item.folder_name != new_folder {
            item.folder_name = new_folder;
            item.folder_id = None;
        }

        item.favorite = patch.favorite;
        if !patch.remove_passkey_fingerprints.is_empty() {
            let to_remove: HashSet<&str> = patch
                .remove_passkey_fingerprints
                .iter()
                .map(String::as_str)
                .collect();
            let salt = self.session_salt;
            item.fido2_credentials.retain(|cred| {
                let fp = salted_token_with_salt(&salt, &cred.credential_id);
                !to_remove.contains(&fp[..16])
            });
        }
        item.revision_date = Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));

        let (site_key, site_display) = normalize_site(&item.uris, &item.name);
        item.site_key = site_key;
        item.site_display = site_display;

        Ok(item.name.clone())
    }

    /// Upgrades all public `http://` URIs on a single login item to `https://` under an undo
    /// checkpoint (leaves local/LAN `http://` URIs untouched, strips explicit `:80`, deduplicates).
    pub fn upgrade_item_uris_to_https(&mut self, item_id: &str) -> Result<usize, String> {
        let Some(pos) = self.logins.iter().position(|l| l.id == item_id) else {
            return Err("未找到目标条目".to_string());
        };
        let has_public_http = self.logins[pos]
            .uris
            .iter()
            .any(|u| is_public_http_uri(&u.uri));
        if !has_public_http {
            return Err("该条目没有可升级的公网 HTTP 网址".to_string());
        }

        self.push_checkpoint();
        let upgraded = apply_https_upgrade_to_item(&mut self.logins[pos]);
        Ok(upgraded)
    }

    /// Atomically upgrades all public `http://` URIs across every affected login item under a
    /// single undo checkpoint. Returns `(upgraded_items_count, upgraded_uris_count)`.
    pub fn upgrade_all_items_uris_to_https(&mut self) -> (usize, usize) {
        let affected_indices: Vec<usize> = self
            .logins
            .iter()
            .enumerate()
            .filter(|(_, item)| item.uris.iter().any(|u| is_public_http_uri(&u.uri)))
            .map(|(idx, _)| idx)
            .collect();
        if affected_indices.is_empty() {
            return (0, 0);
        }

        self.push_checkpoint();
        let mut total_uris = 0usize;
        for idx in &affected_indices {
            total_uris += apply_https_upgrade_to_item(&mut self.logins[*idx]);
        }
        (affected_indices.len(), total_uris)
    }

    /// Records the outcome of a server writeback: stamps newly assigned server cipher IDs,
    /// folder IDs and returned revision dates onto local items, then drops all undo checkpoints.
    ///
    /// Why the undo stack must go: checkpoints were captured before the write, so they lack the
    /// new server IDs and still contain items that were just moved to the server Trash (whose
    /// baselines are gone). Restoring one would make the next writeback POST those items again,
    /// duplicating them on the server. The server write is a commit point that undo cannot cross.
    ///
    /// `assigned`: `(local_id, new_server_id, folder_id)`; `folder_updates`: `(local_id, folder_id)`.
    pub fn commit_server_writeback(
        &mut self,
        assigned: &[(String, String, Option<String>)],
        folder_updates: &[(String, Option<String>)],
        server_revisions: &HashMap<String, String>,
    ) {
        for (local_id, server_id, folder_id) in assigned {
            if let Some(item) = self.logins.iter_mut().find(|l| &l.id == local_id) {
                item.original_id = Some(server_id.clone());
                item.folder_id = folder_id.clone();
            }
        }
        for (local_id, folder_id) in folder_updates {
            if let Some(item) = self.logins.iter_mut().find(|l| &l.id == local_id) {
                item.folder_id = folder_id.clone();
            }
        }
        for item in &mut self.logins {
            if let Some(revision) = server_revisions.get(&item.id) {
                item.revision_date = Some(revision.clone());
            }
        }
        self.undo_stack.clear();
    }

    pub fn clear_undo_history(&mut self) {
        self.undo_stack.clear();
    }

    pub fn undo(&mut self) -> bool {
        let Some(cp) = self.undo_stack.pop() else {
            return false;
        };
        self.logins = cp.logins;
        self.kept_separate_groups = cp.kept_separate_groups;
        self.resolved_merges_count = cp.resolved_merges_count;
        true
    }

    /// Auto-merges all exact duplicate groups (same site, same non-empty normalized username,
    /// same non-empty password, and no conflicting TOTP secrets).
    pub fn auto_merge_all_exact_duplicates(&mut self) -> usize {
        let groups = self.compute_exact_duplicate_index_groups();
        if groups.is_empty() {
            return 0;
        }
        self.push_checkpoint();
        let merged = self.apply_exact_merge_groups(groups);
        self.resolved_merges_count += merged;
        merged
    }

    /// Auto-merges a single exact duplicate group identified by its deterministic group_id.
    pub fn auto_merge_single_duplicate_group(&mut self, target_group_id: &str) -> usize {
        let groups: Vec<(String, Vec<usize>)> = self
            .compute_exact_duplicate_index_groups()
            .into_iter()
            .filter(|(gid, _)| gid == target_group_id)
            .collect();
        if groups.is_empty() {
            return 0;
        }
        self.push_checkpoint();
        let merged = self.apply_exact_merge_groups(groups);
        self.resolved_merges_count += merged;
        merged
    }

    fn apply_exact_merge_groups(&mut self, groups: Vec<(String, Vec<usize>)>) -> usize {
        let mut to_remove: HashSet<usize> = HashSet::new();
        let mut merged_count = 0usize;

        let merged_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        for (_, indices) in groups {
            if indices.len() < 2 {
                continue;
            }
            let winner_idx = select_best_winner_index(&self.logins, &indices);
            let loser_items: Vec<VaultLoginItem> = indices
                .iter()
                .copied()
                .filter(|&i| i != winner_idx)
                .map(|i| {
                    to_remove.insert(i);
                    self.logins[i].clone()
                })
                .collect();

            merged_count += loser_items.len();
            merge_into_winner(&mut self.logins[winner_idx], &loser_items, false);
            self.logins[winner_idx].revision_date = Some(merged_at.clone());
        }

        if !to_remove.is_empty() {
            let mut idx = 0usize;
            self.logins.retain(|_| {
                let keep = !to_remove.contains(&idx);
                idx += 1;
                keep
            });
        }
        merged_count
    }

    /// Resolves an N-way conflict group using explicit field-level picks (each field chosen by
    /// source item ID so plaintext passwords never cross IPC). Supports partial group selection via
    /// `included_item_ids` so unrelated accounts on the same domain remain completely untouched.
    pub fn resolve_conflict_with_selection(
        &mut self,
        group_id: &str,
        sel: ConflictMergeSelectionDto,
    ) -> Result<usize, String> {
        let group_indices = self.indices_for_conflict_group(group_id);
        let matching_indices: Vec<usize> = if !sel.included_item_ids.is_empty() {
            let wanted: HashSet<&str> = sel.included_item_ids.iter().map(String::as_str).collect();
            self.logins
                .iter()
                .enumerate()
                .filter(|(_, item)| wanted.contains(item.id.as_str()))
                .map(|(i, _)| i)
                .collect()
        } else {
            group_indices
        };

        if matching_indices.len() < 2 {
            return Err("至少需要勾选 2 条记录才能执行合并".to_string());
        }

        let find_in_group = |id: &str| -> Result<usize, String> {
            matching_indices
                .iter()
                .copied()
                .find(|&i| self.logins[i].id == id)
                .ok_or_else(|| "所选字段来源必须在本次勾选参与合并的条目中".to_string())
        };

        let base_idx = find_in_group(&sel.base_item_id)?;
        // Same rule as `item_priority_key`: an org base would absorb the personal items' data,
        // never be written back by sync, and the personal items would go to the server Trash.
        if self.logins[base_idx].organization_id.is_some()
            && matching_indices
                .iter()
                .any(|&i| self.logins[i].organization_id.is_none())
        {
            return Err(
                "不能以组织条目作为合并基础：同步不会回写组织条目，个人条目却会被移入回收站。请选择个人条目作为基础（其他字段仍可从组织条目选取）"
                    .to_string(),
            );
        }
        let name_idx = find_in_group(&sel.name_from_id)?;
        let username_idx = find_in_group(&sel.username_from_id)?;
        let password_idx = find_in_group(&sel.password_from_id)?;
        let totp_idx = match sel.totp_from_id.as_deref() {
            Some(tid) if !tid.is_empty() => Some(find_in_group(tid)?),
            _ => None,
        };

        self.push_checkpoint();

        let chosen_name = self.logins[name_idx].name.clone();
        let chosen_username = self.logins[username_idx].username.clone();
        let chosen_password = self.logins[password_idx].password.clone();
        let chosen_revision = self.logins[password_idx]
            .raw_login_extra
            .get("passwordRevisionDate")
            .cloned();
        let chosen_totp = totp_idx.map(|i| {
            (
                self.logins[i].totp.clone(),
                self.logins[i].normalized_totp_secret.clone(),
            )
        });

        let base_original_password = self.logins[base_idx].password.clone();
        let base_original_rev = self.logins[base_idx].revision_date.clone();
        let base_original_username = self.logins[base_idx].username.clone();
        let base_original_totp = self.logins[base_idx].totp.clone();
        let base_original_totp_norm = self.logins[base_idx].normalized_totp_secret.clone();

        let loser_indices: HashSet<usize> = matching_indices
            .iter()
            .copied()
            .filter(|&i| i != base_idx)
            .collect();

        let loser_items: Vec<VaultLoginItem> = loser_indices
            .iter()
            .map(|&i| self.logins[i].clone())
            .collect();

        {
            let winner = &mut self.logins[base_idx];

            if !chosen_name.trim().is_empty() {
                winner.name = chosen_name;
            }
            winner.username = chosen_username;
            winner.normalized_username = normalize_username(&winner.username);
            winner.password = chosen_password;
            if let Some(date) = chosen_revision {
                winner.raw_login_extra.insert("passwordRevisionDate".into(), date);
            } else {
                winner.raw_login_extra.remove("passwordRevisionDate");
            }

            if let Some((t_val, t_norm)) = chosen_totp {
                winner.totp = t_val;
                winner.normalized_totp_secret = t_norm;
            }

            if sel.merge_metadata {
                // Archive base item's original password if replaced
                if !base_original_password.is_empty()
                    && base_original_password.as_str() != winner.password.as_str()
                    && !winner
                        .password_history
                        .iter()
                        .any(|h| h.password.as_str() == base_original_password.as_str())
                {
                    winner.password_history.push(PasswordHistoryEntry {
                        last_used_date: base_original_rev.unwrap_or_else(|| {
                            Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                        }),
                        password: base_original_password,
                    });
                }

                // Preserve base item's original differing username as custom field
                let base_u_trimmed = base_original_username.trim();
                if !base_u_trimmed.is_empty()
                    && normalize_username(base_u_trimmed) != winner.normalized_username
                    && !winner.fields.iter().any(|f| {
                        f.name.as_deref() == Some("备用登录名")
                            && f.value.as_ref().map(|v| v.as_str()) == Some(base_u_trimmed)
                    })
                {
                    winner.fields.push(CustomField {
                        name: Some("备用登录名".to_string()),
                        value: Some(SecretString::from(base_u_trimmed)),
                        field_type: 0,
                        linked_id: None,
                        extra: serde_json::Map::new(),
                    });
                }

                // Preserve base item's original differing TOTP as hidden custom field
                if let Some(orig_t) = base_original_totp {
                    let differs = winner.normalized_totp_secret != base_original_totp_norm
                        && !orig_t.is_empty();
                    if differs
                        && !winner.fields.iter().any(|f| {
                            f.name.as_deref() == Some("备用 TOTP")
                                && f.value.as_ref().map(|v| v.as_str()) == Some(orig_t.as_str())
                        })
                    {
                        winner.fields.push(CustomField {
                            name: Some("备用 TOTP".to_string()),
                            value: Some(orig_t),
                            field_type: 1,
                            linked_id: None,
                            extra: serde_json::Map::new(),
                        });
                    }
                }

                merge_into_winner(winner, &loser_items, true);
            }

            winner.revision_date =
                Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
            let (sk, sd) = normalize_site(&winner.uris, &winner.name);
            winner.site_key = sk;
            winner.site_display = sd;
        }

        let removed = loser_indices.len();
        let mut idx = 0usize;
        self.logins.retain(|_| {
            let keep = !loser_indices.contains(&idx);
            idx += 1;
            keep
        });

        self.resolved_merges_count += removed;
        Ok(removed)
    }

    /// Convenience wrapper around `resolve_conflict_with_selection` that picks every field
    /// from a single `winner_id` item.
    pub fn resolve_conflict_choose_winner(
        &mut self,
        group_id: &str,
        winner_id: &str,
        merge_metadata: bool,
    ) -> Result<usize, String> {
        self.resolve_conflict_with_selection(
            group_id,
            ConflictMergeSelectionDto {
                included_item_ids: Vec::new(),
                base_item_id: winner_id.to_string(),
                name_from_id: winner_id.to_string(),
                username_from_id: winner_id.to_string(),
                password_from_id: winner_id.to_string(),
                totp_from_id: None,
                merge_metadata,
            },
        )
    }

    /// Marks an N-way conflict group as intentionally separate (keep all entries untouched).
    pub fn resolve_conflict_keep_all(&mut self, group_id: &str) -> Result<(), String> {
        let count = self.indices_for_conflict_group(group_id).len();
        if count < 2 {
            return Err("未找到对应的冲突组".to_string());
        }
        self.push_checkpoint();
        self.kept_separate_groups.insert(group_id.to_string());
        Ok(())
    }

    fn indices_for_conflict_group(&self, group_id: &str) -> Vec<usize> {
        if group_id.starts_with("alias:") {
            self.logins
                .iter()
                .enumerate()
                .filter(|(_, item)| {
                    !item.password.is_empty() && self.alias_group_key(item) == group_id
                })
                .map(|(i, _)| i)
                .collect()
        } else if group_id.starts_with("totpalias:") {
            self.logins
                .iter()
                .enumerate()
                .filter(|(_, item)| self.totp_alias_group_key(item).as_deref() == Some(group_id))
                .map(|(i, _)| i)
                .collect()
        } else if let Some(site_key) = group_id.strip_prefix("blankuser:") {
            self.logins
                .iter()
                .enumerate()
                .filter(|(_, item)| item.site_key == site_key)
                .map(|(i, _)| i)
                .collect()
        } else {
            self.logins
                .iter()
                .enumerate()
                .filter(|(_, item)| conflict_group_key(item) == group_id)
                .map(|(i, _)| i)
                .collect()
        }
    }

    /// Builds a complete masked snapshot safe to transmit to the WebView.
    pub fn build_snapshot(&self) -> VaultSnapshotDto {
        let sources: HashMap<&str, &ImportSource> = self
            .sources
            .iter()
            .map(|s| (s.id.as_str(), s))
            .collect();

        let evaluations = self.evaluate_all_passwords();

        let masked_items: Vec<MaskedItemDto> = self
            .logins
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let source = sources.get(item.source_id.as_str());
                let label = source.map_or("未知来源", |s| s.label.as_str());
                // A pull regenerates local IDs. Scope the opaque pin to the cloud account
                // and session so matching server IDs in another vault never share a pin.
                let pin_key = source.and_then(|s| s.cloud_account.as_deref())
                    .zip(item.original_id.as_deref())
                    .map(|(account, id)| {
                        let mut hash = Sha256::new();
                        hash.update(self.session_salt);
                        hash.update(b"vault-pin");
                        hash.update(account.len().to_be_bytes());
                        hash.update(account.as_bytes());
                        hash.update(id.as_bytes());
                        hex_encode(&hash.finalize())
                    });
                let score = evaluations[i].as_ref().map(|e| e.score);
                let pwd_fp = if item.password.is_empty() {
                    None
                } else {
                    Some(self.salted_password_token(item.password.as_str())[..16].to_string())
                };
                let passkeys: Vec<PasskeySummaryDto> = item
                    .fido2_credentials
                    .iter()
                    .map(|c| {
                        let fp = self.salted_password_token(&c.credential_id)[..16].to_string();
                        PasskeySummaryDto {
                            credential_id_short: shorten_credential_id(&c.credential_id),
                            credential_fingerprint: fp,
                            rp_id: c.rp_id.clone(),
                            rp_name: c.rp_name.clone(),
                            user_name: c.user_name.clone(),
                            creation_date: c.creation_date.clone(),
                        }
                    })
                    .collect();
                to_masked_dto(item, label, score, pwd_fp, passkeys, pin_key)
            })
            .collect();

        // 1. Exact duplicate groups
        let exact_index_groups = self.compute_exact_duplicate_index_groups();
        let mut auto_mergeable_redundant_count = 0usize;
        let exact_duplicate_groups: Vec<ExactDuplicateGroupDto> = exact_index_groups
            .into_iter()
            .map(|(gid, indices)| {
                let winner_idx = select_best_winner_index(&self.logins, &indices);
                let first = &self.logins[indices[0]];
                auto_mergeable_redundant_count += indices.len().saturating_sub(1);
                let item_ids = indices.iter().map(|&i| self.logins[i].id.clone()).collect();
                ExactDuplicateGroupDto {
                    group_id: gid,
                    site_key: first.site_key.clone(),
                    site_display: first.site_display.clone(),
                    username: first.username.clone(),
                    recommended_winner_id: self.logins[winner_idx].id.clone(),
                    item_ids,
                }
            })
            .collect();

        // 2. N-way conflict groups (password/2FA diffs + same-site same-password username aliases)
        let conflict_index_groups = self.compute_conflict_index_groups();
        let alias_index_groups = self.compute_alias_conflict_index_groups();

        let conflict_site_keys: HashSet<&str> = conflict_index_groups
            .iter()
            .chain(alias_index_groups.iter())
            .filter_map(|(_, idxs)| idxs.first().map(|&i| self.logins[i].site_key.as_str()))
            .collect();

        let mut conflict_groups: Vec<ConflictGroupDto> = conflict_index_groups
            .into_iter()
            .map(|(gid, indices)| {
                let first = &self.logins[indices[0]];
                let item_ids = indices.iter().map(|&i| self.logins[i].id.clone()).collect();
                ConflictGroupDto {
                    group_id: gid,
                    conflict_kind: ConflictKind::PasswordDiff,
                    site_key: first.site_key.clone(),
                    site_display: first.site_display.clone(),
                    username: first.username.clone(),
                    item_ids,
                }
            })
            .collect();

        for (gid, indices) in alias_index_groups {
            let first = &self.logins[indices[0]];
            let mut distinct_names: Vec<String> = Vec::new();
            for &i in &indices {
                let u = if self.logins[i].username.trim().is_empty() {
                    "（无用户名）".to_string()
                } else {
                    self.logins[i].username.clone()
                };
                if !distinct_names.contains(&u) {
                    distinct_names.push(u);
                }
            }
            let item_ids = indices.iter().map(|&i| self.logins[i].id.clone()).collect();
            conflict_groups.push(ConflictGroupDto {
                group_id: gid,
                conflict_kind: ConflictKind::UsernameAlias,
                site_key: first.site_key.clone(),
                site_display: first.site_display.clone(),
                username: distinct_names.join(" / "),
                item_ids,
            });
        }

        // 3. Site clusters
        let mut by_site: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, item) in self.logins.iter().enumerate() {
            by_site.entry(item.site_key.clone()).or_default().push(i);
        }

        let mut site_clusters: Vec<SiteClusterDto> = by_site
            .into_iter()
            .map(|(site_key, indices)| {
                let display = self.logins[indices[0]].site_display.clone();
                let unique_usernames = indices
                    .iter()
                    .map(|&i| self.logins[i].normalized_username.as_str())
                    .collect::<HashSet<_>>()
                    .len();
                let has_conflicts = conflict_site_keys.contains(site_key.as_str());
                let item_ids = indices.iter().map(|&i| self.logins[i].id.clone()).collect();
                SiteClusterDto {
                    site_key,
                    site_display: display,
                    account_count: indices.len(),
                    unique_usernames,
                    has_conflicts,
                    item_ids,
                }
            })
            .collect();

        site_clusters.sort_by(|a, b| {
            b.has_conflicts
                .cmp(&a.has_conflicts)
                .then_with(|| b.account_count.cmp(&a.account_count))
                .then_with(|| a.site_display.cmp(&b.site_display))
        });

        // 4. Security audit (reuse + weak passwords)
        let audit = self.build_security_audit(&masked_items, &evaluations);

        VaultSnapshotDto {
            sources: self.sources.clone(),
            items: masked_items,
            total_login_items: self.logins.len(),
            non_login_count: self.non_logins.len(),
            exact_duplicate_groups,
            auto_mergeable_redundant_count,
            conflict_groups,
            site_clusters,
            audit,
            can_undo: !self.undo_stack.is_empty(),
            undo_depth: self.undo_stack.len(),
            resolved_merges_count: self.resolved_merges_count,
        }
    }

    fn compute_exact_duplicate_index_groups(&self) -> Vec<(String, Vec<usize>)> {
        // Key: (site_key, normalized_username, salted_password_hash)
        let mut buckets: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();

        for (i, item) in self.logins.iter().enumerate() {
            // Never auto-merge empty usernames or Passkey-only (empty password) items
            if item.normalized_username.is_empty() || item.password.is_empty() {
                continue;
            }
            let pwd_token = self.salted_password_token(item.password.as_str());
            buckets
                .entry((
                    item.site_key.clone(),
                    item.normalized_username.clone(),
                    pwd_token,
                ))
                .or_default()
                .push(i);
        }

        let mut result = Vec::new();
        for ((site_key, norm_user, pwd_token), indices) in buckets {
            if indices.len() < 2 {
                continue;
            }
            // If items in this bucket carry conflicting non-empty TOTP secrets, keep them out of auto-merge
            if has_conflicting_totp(&self.logins, &indices) {
                continue;
            }
            let gid = format!("dup:{site_key}::{norm_user}::{}", &pwd_token[..12]);
            result.push((gid, indices));
        }
        result
    }

    fn compute_conflict_index_groups(&self) -> Vec<(String, Vec<usize>)> {
        let mut buckets: BTreeMap<String, Vec<usize>> = BTreeMap::new();

        for (i, item) in self.logins.iter().enumerate() {
            if item.normalized_username.is_empty() {
                continue;
            }
            let key = conflict_group_key(item);
            if self.kept_separate_groups.contains(&key) {
                continue;
            }
            buckets.entry(key).or_default().push(i);
        }

        let mut result = Vec::new();
        for (gid, indices) in buckets {
            if indices.len() < 2 {
                continue;
            }

            let distinct_passwords: HashSet<&str> = indices
                .iter()
                .map(|&i| self.logins[i].password.as_str())
                .collect();

            let all_empty_password = distinct_passwords.len() == 1 && distinct_passwords.contains("");
            let totp_conflict = has_conflicting_totp(&self.logins, &indices);

            if distinct_passwords.len() > 1 || all_empty_password || totp_conflict {
                result.push((gid, indices));
            }
        }
        result
    }

    fn compute_alias_conflict_index_groups(&self) -> Vec<(String, Vec<usize>)> {
        let mut buckets: BTreeMap<String, Vec<usize>> = BTreeMap::new();

        for (i, item) in self.logins.iter().enumerate() {
            if item.password.is_empty() {
                continue;
            }
            let key = self.alias_group_key(item);
            if self.kept_separate_groups.contains(&key) {
                continue;
            }
            buckets.entry(key).or_default().push(i);
        }

        let mut result = Vec::new();
        let mut covered_indices: HashSet<usize> = HashSet::new();

        for (gid, indices) in buckets {
            if indices.len() < 2 {
                continue;
            }
            let distinct_usernames: HashSet<&str> = indices
                .iter()
                .map(|&i| self.logins[i].normalized_username.as_str())
                .collect();
            if distinct_usernames.len() < 2 {
                continue;
            }
            // Two distinct emails (e.g. a@163.com vs a@gmail.com) or two distinct phone numbers
            // are clearly separate accounts, NOT dual-login aliases of the same account.
            if distinct_usernames.iter().all(|u| is_email(u))
                || distinct_usernames.iter().all(|u| is_phone(u))
            {
                continue;
            }
            for &idx in &indices {
                covered_indices.insert(idx);
            }
            result.push((gid, indices));
        }

        // Also detect same-site entries sharing the EXACT same normalized TOTP secret
        // (e.g. email + password + 2FA vs handle + Passkey + same 2FA on github.com)
        let mut by_site_totp: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, item) in self.logins.iter().enumerate() {
            if let Some(gid) = self.totp_alias_group_key(item) {
                if !self.kept_separate_groups.contains(&gid) {
                    by_site_totp.entry(gid).or_default().push(i);
                }
            }
        }
        for (gid, indices) in by_site_totp {
            if indices.len() < 2 {
                continue;
            }
            let distinct_usernames: HashSet<&str> = indices
                .iter()
                .map(|&i| self.logins[i].normalized_username.as_str())
                .collect();
            if distinct_usernames.len() < 2 {
                continue;
            }
            if indices.iter().all(|i| covered_indices.contains(i)) {
                continue;
            }
            for &idx in &indices {
                covered_indices.insert(idx);
            }
            result.push((gid, indices));
        }

        // Also surface same-site incomplete entries that have a blank username alongside other
        // accounts on the same registrable domain (e.g. `id.tvb.com` blank user + `member.tvb.com`)
        let mut by_site: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, item) in self.logins.iter().enumerate() {
            by_site.entry(item.site_key.as_str()).or_default().push(i);
        }
        for (site_key, indices) in by_site {
            if indices.len() < 2 {
                continue;
            }
            let has_blank = indices
                .iter()
                .any(|&i| self.logins[i].normalized_username.is_empty());
            if !has_blank {
                continue;
            }
            let gid = format!("blankuser:{site_key}");
            if self.kept_separate_groups.contains(&gid) {
                continue;
            }
            // Skip if all items in this site are already covered by an alias group above
            if indices.iter().all(|i| covered_indices.contains(i)) {
                continue;
            }
            result.push((gid, indices));
        }

        result
    }

    fn alias_group_key(&self, item: &VaultLoginItem) -> String {
        let token = self.salted_password_token(item.password.as_str());
        format!("alias:{}::{}", item.site_key, &token[..16])
    }

    fn totp_alias_group_key(&self, item: &VaultLoginItem) -> Option<String> {
        let norm_totp = item
            .normalized_totp_secret
            .as_ref()
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())?;
        let token = self.salted_password_token(norm_totp);
        Some(format!("totpalias:{}::{}", item.site_key, &token[..16]))
    }

    fn build_security_audit(
        &self,
        masked_items: &[MaskedItemDto],
        evaluations: &[Option<PasswordEval>],
    ) -> SecurityAuditDto {
        let masked_by_id: HashMap<&str, &MaskedItemDto> =
            masked_items.iter().map(|m| (m.id.as_str(), m)).collect();
        let m = |id: &str| masked_by_id[id];
        let mut by_pwd_hash: HashMap<String, Vec<usize>> = HashMap::new();

        for (i, item) in self.logins.iter().enumerate() {
            if item.password.is_empty() {
                continue;
            }
            let token = self.salted_password_token(item.password.as_str());
            by_pwd_hash.entry(token).or_default().push(i);
        }

        let mut reuse_groups: Vec<ReuseGroupDto> = Vec::new();
        let mut reused_item_indices: HashSet<usize> = HashSet::new();

        for (token, indices) in by_pwd_hash {
            // Only flag password reuse when shared across >= 2 distinct (site_key, username) accounts
            let distinct_accounts: HashSet<(&str, &str)> = indices
                .iter()
                .map(|&i| {
                    (
                        self.logins[i].site_key.as_str(),
                        self.logins[i].normalized_username.as_str(),
                    )
                })
                .collect();

            if distinct_accounts.len() < 2 {
                continue;
            }

            let distinct_sites: HashSet<&str> = indices
                .iter()
                .map(|&i| self.logins[i].site_key.as_str())
                .collect();

            for &i in &indices {
                reused_item_indices.insert(i);
            }

            let first = &self.logins[indices[0]];
            let strength_score = evaluations[indices[0]].as_ref().map(|e| e.score).unwrap_or(0);
            let item_ids = indices.iter().map(|&i| self.logins[i].id.clone()).collect();

            reuse_groups.push(ReuseGroupDto {
                reuse_group_id: format!("reuse_{}", &token[..16]),
                masked_password: first.password.masked_password(),
                password_length: first.password.char_len(),
                strength_score,
                site_count: distinct_sites.len(),
                item_ids,
            });
        }

        reuse_groups.sort_by(|a, b| {
            b.site_count
                .cmp(&a.site_count)
                .then_with(|| b.item_ids.len().cmp(&a.item_ids.len()))
        });

        let mut weak_items: Vec<WeakPasswordDto> = Vec::new();
        let mut no_2fa_high_risk_count = 0usize;

        for (i, eval_opt) in evaluations.iter().enumerate() {
            if let Some(eval) = eval_opt {
                if eval.score <= 2 {
                    if !self.logins[i].totp.is_some()
                        && self.logins[i].fido2_credentials.is_empty()
                    {
                        no_2fa_high_risk_count += 1;
                    }
                    weak_items.push(WeakPasswordDto {
                        item_id: self.logins[i].id.clone(),
                        score: eval.score,
                        warning: eval.warning.clone(),
                        suggestions: eval.suggestions.clone(),
                    });
                }
            }
        }

        weak_items.sort_by(|a, b| {
            a.score.cmp(&b.score).then_with(|| {
                m(&a.item_id)
                    .password_length
                    .cmp(&m(&b.item_id).password_length)
            })
        });

        let mut breached_items: Vec<BreachedPasswordDto> = Vec::new();
        let mut unchecked_password_count = 0usize;
        if self.breach_checked_at.is_some() {
            for (i, item) in self.logins.iter().enumerate() {
                if item.password.is_empty() {
                    continue;
                }
                let token = self.salted_password_token(item.password.as_str());
                if !self.breach_checked_tokens.contains(&token) {
                    unchecked_password_count += 1;
                    continue;
                }
                if let Some(&count) = self.breach_counts_by_token.get(&token) {
                    if count > 0 {
                        breached_items.push(BreachedPasswordDto {
                            item_id: self.logins[i].id.clone(),
                            breach_count: count,
                        });
                    }
                }
            }
            breached_items.sort_by(|a, b| {
                b.breach_count
                    .cmp(&a.breach_count)
                    .then_with(|| m(&a.item_id).site_display.cmp(&m(&b.item_id).site_display))
            });
        }

        // Unsecured websites: public `http://` URIs (ignores localhost / RFC1918 LAN / .local)
        let mut unsecured_items: Vec<UnsecuredSiteDto> = Vec::new();
        for (i, item) in self.logins.iter().enumerate() {
            let http_uris: Vec<String> = item
                .uris
                .iter()
                .filter(|u| is_public_http_uri(&u.uri))
                .map(|u| u.uri.trim().to_string())
                .collect();
            if !http_uris.is_empty() {
                unsecured_items.push(UnsecuredSiteDto {
                    item_id: self.logins[i].id.clone(),
                    http_uris,
                });
            }
        }
        unsecured_items.sort_by(|a, b| m(&a.item_id).site_display.cmp(&m(&b.item_id).site_display));

        // Inactive 2FA / Passkey-ready sites: items with password, no TOTP, and no Passkey
        // whose site is known to support 2FA and/or Passkey
        let mut missing_2fa_items: Vec<Missing2faItemDto> = Vec::new();
        for (i, item) in self.logins.iter().enumerate() {
            if item.password.is_empty() || item.totp.is_some() || !item.fido2_credentials.is_empty()
            {
                continue;
            }
            if let Some((supports_2fa, supports_passkey)) =
                site_security_capabilities(&item.site_display)
            {
                missing_2fa_items.push(Missing2faItemDto {
                    item_id: self.logins[i].id.clone(),
                    supports_2fa,
                    supports_passkey,
                });
            }
        }
        missing_2fa_items.sort_by(|a, b| {
            b.supports_passkey
                .cmp(&a.supports_passkey)
                .then_with(|| m(&a.item_id).site_display.cmp(&m(&b.item_id).site_display))
        });

        let security_score = compute_watchtower_score(
            self.logins.len(),
            breached_items.len(),
            reused_item_indices.len(),
            weak_items.len(),
            unsecured_items.len(),
            missing_2fa_items.len(),
        );

        SecurityAuditDto {
            security_score,
            reuse_groups,
            reused_item_count: reused_item_indices.len(),
            weak_items,
            no_2fa_high_risk_count,
            breached_items,
            breach_checked_at: self.breach_checked_at.clone(),
            checked_unique_passwords: self.checked_unique_passwords,
            unchecked_password_count,
            unsecured_items,
            missing_2fa_items,
        }
    }

    fn salted_password_token(&self, password: &str) -> String {
        salted_token_with_salt(&self.session_salt, password)
    }

    /// Evaluates every login password with zxcvbn, reusing cached results. The cache is rebuilt
    /// from only the keys used in this pass, so edited/deleted passwords are evicted and its size
    /// never exceeds the current number of logins.
    fn evaluate_all_passwords(&self) -> Vec<Option<PasswordEval>> {
        let mut previous = self.password_eval_cache.take();
        let mut current: HashMap<String, PasswordEval> = HashMap::new();
        let evaluations = self
            .logins
            .iter()
            .map(|item| {
                if item.password.is_empty() {
                    return None;
                }
                let key = self.password_eval_key(item);
                if let Some(hit) = current.get(&key) {
                    return Some(hit.clone());
                }
                let eval = previous.remove(&key).or_else(|| evaluate_password(item))?;
                current.insert(key, eval.clone());
                Some(eval)
            })
            .collect();
        *self.password_eval_cache.borrow_mut() = current;
        evaluations
    }

    /// The zxcvbn score depends on the password AND the user inputs (username, site, name), so
    /// all of them are part of the key. Each part is length-prefixed so that different splits of
    /// the same concatenated bytes can never collide.
    fn password_eval_key(&self, item: &VaultLoginItem) -> String {
        let mut material = String::new();
        for part in [
            item.password.as_str(),
            item.username.as_str(),
            item.site_display.as_str(),
            item.name.as_str(),
        ] {
            material.push_str(&part.len().to_string());
            material.push(':');
            material.push_str(part);
        }
        let key = self.salted_password_token(&material);
        material.zeroize();
        key
    }
}

fn salted_token_with_salt(salt: &[u8; 32], value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest)
}

fn shorten_credential_id(raw: &str) -> String {
    let trimmed = raw.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 12 {
        return trimmed.to_string();
    }
    let head: String = chars.iter().take(6).collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

fn append_backup_totp_field(item: &mut VaultLoginItem, secret_uri: SecretString) {
    let already_exists = item.fields.iter().any(|f| {
        f.name.as_deref() == Some("备用 TOTP")
            && f.value
                .as_ref()
                .is_some_and(|v| v.as_str() == secret_uri.as_str())
    });
    if !already_exists {
        item.fields.push(CustomField {
            name: Some("备用 TOTP".to_string()),
            value: Some(secret_uri),
            field_type: 1,
            linked_id: None,
            extra: serde_json::Map::new(),
        });
    }
}

fn generate_session_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    salt[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    salt
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn conflict_group_key(item: &VaultLoginItem) -> String {
    format!("conflict:{}::{}", item.site_key, item.normalized_username)
}

fn is_email(norm_username: &str) -> bool {
    let Some((local, domain)) = norm_username.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && domain.contains('.') && !domain.contains('@')
}

fn is_phone(norm_username: &str) -> bool {
    let digits: usize = norm_username.chars().filter(|c| c.is_ascii_digit()).count();
    let only_phone_chars = !norm_username.is_empty()
        && norm_username
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' ' | '(' | ')'));
    only_phone_chars && (7..=15).contains(&digits)
}

fn is_non_public_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || is_cgnat
}

fn is_non_public_ipv6(v6: std::net::Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped);
    }
    let seg0 = v6.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    v6.is_loopback() || v6.is_unspecified() || is_ula || is_link_local
}

/// Returns true only for public `http://` URLs (ignoring localhost, private LAN/CGNAT IPs, `.local`).
/// Never slices raw UTF-8 strings by byte index.
pub fn is_public_http_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    let unbracketed = lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => !is_non_public_ipv4(v4),
            std::net::IpAddr::V6(v6) => !is_non_public_ipv6(v6),
        };
    }
    !(lower == "localhost"
        || !lower.contains('.')
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa"))
}

/// Converts a single public `http://` URI to `https://` using `url::Url` (stripping explicit `:80`).
fn upgrade_single_http_uri(raw: &str) -> Option<String> {
    if !is_public_http_uri(raw) {
        return None;
    }
    let mut parsed = url::Url::parse(raw.trim()).ok()?;
    if parsed.port() == Some(80) {
        let _ = parsed.set_port(None);
    }
    parsed.set_scheme("https").ok()?;
    // Avoid appending a trailing `/` if the original bare-host URI had none
    let had_path_slash = raw
        .trim()
        .get(7..)
        .is_some_and(|after_scheme| after_scheme.contains('/'));
    let mut out = parsed.to_string();
    if !had_path_slash && out.ends_with('/') {
        out.pop();
    }
    Some(out)
}

/// Upgrades all public `http://` URIs on `item`, deduplicating any resulting duplicate `https://`
/// entries while preserving existing `match_type`/`extra` metadata, and refreshes `site_key`.
fn apply_https_upgrade_to_item(item: &mut VaultLoginItem) -> usize {
    let mut upgraded = 0usize;
    let existing = std::mem::take(&mut item.uris);

    // Pre-collect canonical keys of already-HTTPS URIs so upgrading `http://a` doesn't duplicate
    // an existing `https://a` (preserving the existing HTTPS entry's match_type/extra).
    let already_https_keys: HashSet<String> = existing
        .iter()
        .filter(|u| !is_public_http_uri(&u.uri))
        .map(|u| canonical_uri_key(&u.uri))
        .collect();

    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut out: Vec<LoginUri> = Vec::with_capacity(existing.len());

    for mut u in existing {
        if let Some(https_uri) = upgrade_single_http_uri(&u.uri) {
            upgraded += 1;
            let key = canonical_uri_key(&https_uri);
            if already_https_keys.contains(&key) || !seen_keys.insert(key) {
                continue;
            }
            u.uri = https_uri;
            out.push(u);
        } else {
            let key = canonical_uri_key(&u.uri);
            if seen_keys.insert(key) {
                out.push(u);
            }
        }
    }

    item.uris = out;
    if upgraded > 0 {
        item.revision_date = Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        let (site_key, site_display) = normalize_site(&item.uris, &item.name);
        item.site_key = site_key;
        item.site_display = site_display;
    }
    upgraded
}

/// Curated Watchtower database of major global & Chinese services that support 2FA / Passkey.
/// Returns `Some((supports_2fa, supports_passkey))`.
pub fn site_security_capabilities(site_display: &str) -> Option<(bool, bool)> {
    let domain = site_display.trim().to_ascii_lowercase();
    match domain.as_str() {
        // Sites supporting BOTH 2FA and Passkeys
        "google.com"
        | "apple.com"
        | "icloud.com"
        | "github.com"
        | "microsoft.com"
        | "live.com"
        | "outlook.com"
        | "amazon.com"
        | "amazon.co.jp"
        | "cloudflare.com"
        | "paypal.com"
        | "x.com"
        | "twitter.com"
        | "discord.com"
        | "openai.com"
        | "chatgpt.com"
        | "stripe.com"
        | "notion.so"
        | "figma.com"
        | "vercel.com"
        | "linear.app"
        | "shopify.com"
        | "ebay.com"
        | "adobe.com"
        | "dropbox.com"
        | "linkedin.com"
        | "facebook.com"
        | "instagram.com"
        | "tiktok.com"
        | "binance.com"
        | "okx.com"
        | "bybit.com"
        | "coinbase.com"
        | "kraken.com"
        | "playstation.com"
        | "sony.com"
        | "nintendo.com"
        | "uber.com"
        | "airbnb.com"
        | "whatsapp.com"
        | "1password.com"
        | "bitwarden.com"
        | "tailscale.com"
        | "npmjs.com"
        | "pypi.org"
        | "gitlab.com"
        | "atlassian.com"
        | "slack.com"
        | "zoom.us"
        | "reddit.com"
        | "office.com"
        | "linux.do" => Some((true, true)),

        // Sites supporting 2FA (TOTP / App / Hardware)
        "steampowered.com"
        | "steamcommunity.com"
        | "epicgames.com"
        | "twitch.tv"
        | "docker.com"
        | "digitalocean.com"
        | "hetzner.com"
        | "vultr.com"
        | "linode.com"
        | "oracle.com"
        | "heroku.com"
        | "netlify.com"
        | "supabase.com"
        | "render.com"
        | "fly.io"
        | "sentry.io"
        | "synology.com"
        | "wordpress.com"
        | "evernote.com"
        | "yinxiang.com"
        | "v2ex.com"
        | "namecheap.com"
        | "porkbun.com"
        | "godaddy.com"
        | "proton.me"
        | "protonmail.com"
        | "fastmail.com"
        | "tuta.com"
        | "anthropic.com"
        | "claude.ai"
        | "huggingface.co"
        | "telegram.org"
        | "telegram.me"
        | "aliyun.com"
        | "alibabacloud.com"
        | "taobao.com"
        | "alipay.com"
        | "tencent.com"
        | "qq.com"
        | "wechat.com"
        | "bilibili.com"
        | "weibo.com"
        | "jd.com"
        | "baidu.com"
        | "163.com"
        | "126.com"
        | "zhihu.com"
        | "douban.com"
        | "feishu.cn"
        | "larksuite.com"
        | "gitee.com"
        | "coding.net"
        | "huawei.com"
        | "xiaomi.com"
        | "mi.com"
        | "dmit.io"
        | "bandwagonhost.com"
        | "bwh81.net"
        | "wise.com"
        | "revolut.com"
        | "interactivebrokers.com"
        | "futunn.com"
        | "moomoo.com" => Some((true, false)),

        _ => None,
    }
}

fn compute_watchtower_score(
    total_logins: usize,
    breached_count: usize,
    reused_count: usize,
    weak_count: usize,
    unsecured_count: usize,
    missing_2fa_count: usize,
) -> u8 {
    if total_logins == 0 {
        return 100;
    }
    let total = total_logins as f64;
    let penalty_breach = ((breached_count as f64 / total) * 55.0).min(40.0)
        + if breached_count > 0 { 8.0 } else { 0.0 };
    let penalty_weak = ((weak_count as f64 / total) * 35.0).min(25.0);
    let penalty_reuse = ((reused_count as f64 / total) * 30.0).min(22.0);
    let penalty_2fa = ((missing_2fa_count as f64 / total) * 18.0).min(12.0);
    let penalty_http = ((unsecured_count as f64 / total) * 12.0).min(8.0);

    let score = (100.0 - penalty_breach - penalty_weak - penalty_reuse - penalty_2fa - penalty_http)
        .round()
        .clamp(0.0, 100.0);
    score as u8
}

fn has_conflicting_totp(logins: &[VaultLoginItem], indices: &[usize]) -> bool {
    let distinct_totps: HashSet<&str> = indices
        .iter()
        .filter_map(|&i| {
            logins[i]
                .normalized_totp_secret
                .as_ref()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
        })
        .collect();
    distinct_totps.len() > 1
}

/// Winner priority, highest first: personal (non-organization), Passkey, TOTP, notes, folder,
/// primary source, revision date, URI count. Personal first is a hard rule: sync never writes
/// organization items, so data merged into an org winner would never reach the server while the
/// personal losers are moved to the server Trash.
fn select_best_winner_index(logins: &[VaultLoginItem], indices: &[usize]) -> usize {
    *indices
        .iter()
        .max_by(|&&a, &&b| item_priority_key(&logins[a]).cmp(&item_priority_key(&logins[b])))
        .unwrap_or(&indices[0])
}

fn item_priority_key(
    item: &VaultLoginItem,
) -> (bool, usize, bool, bool, bool, bool, String, usize) {
    (
        item.organization_id.is_none(),
        item.fido2_credentials.len(),
        item.totp.is_some(),
        item.notes.as_ref().is_some_and(|n| !n.is_empty()),
        item.folder_name.is_some(),
        item.is_from_primary,
        item.revision_date.clone().unwrap_or_default(),
        item.uris.len() + item.fields.len(),
    )
}

/// Losslessly merges metadata from `others` into `winner`.
/// When `archive_other_passwords` is true (conflict resolution), differing non-empty passwords
/// are archived into `winner.password_history` (see `normalize_password_history` for ordering and
/// the 5-entry cap) so nothing is ever irreversibly lost.
pub fn merge_into_winner(
    winner: &mut VaultLoginItem,
    others: &[VaultLoginItem],
    archive_other_passwords: bool,
) {
    // 1. Collect existing canonical URI keys
    let mut seen_uris: HashSet<String> = winner
        .uris
        .iter()
        .map(|u| canonical_uri_key(&u.uri))
        .collect();

    // 2. Collect existing Passkey credential IDs
    let mut seen_passkeys: HashSet<String> = winner
        .fido2_credentials
        .iter()
        .map(|c| c.credential_id.clone())
        .collect();

    // 3. Collect existing custom field fingerprints
    let mut seen_fields: HashSet<(String, String, u8)> = winner
        .fields
        .iter()
        .map(|f| {
            (
                f.name.clone().unwrap_or_default(),
                f.value
                    .as_ref()
                    .map(|v| v.as_str().to_string())
                    .unwrap_or_default(),
                f.field_type,
            )
        })
        .collect();

    // 4. Collect existing password history entries
    let mut seen_history: HashSet<String> = winner
        .password_history
        .iter()
        .map(|h| h.password.as_str().to_string())
        .collect();

    for other in others {
        // Adopt original_id if winner lacks one
        if winner.original_id.is_none() && other.original_id.is_some() {
            winner.original_id = other.original_id.clone();
        }

        // Adopt non-empty name
        if winner.name.trim().is_empty() && !other.name.trim().is_empty() {
            winner.name = other.name.clone();
        }

        // Adopt non-empty username if winner had a blank username (e.g. Passkey-only or incomplete save)
        if winner.normalized_username.is_empty() && !other.username.trim().is_empty() {
            winner.username = other.username.trim().to_string();
            winner.normalized_username = normalize_username(&winner.username);
        }

        // Adopt non-empty password if winner was Passkey-only (empty password)
        if winner.password.is_empty() && !other.password.is_empty() {
            winner.password = other.password.clone();
            winner.raw_login_extra.remove("passwordRevisionDate");
        }

        // Adopt folder if winner lacks one
        if winner.folder_name.is_none() && other.folder_name.is_some() {
            winner.folder_name = other.folder_name.clone();
            winner.folder_id = other.folder_id.clone();
        }

        winner.favorite |= other.favorite;
        if other.reprompt.unwrap_or(0) > winner.reprompt.unwrap_or(0) {
            winner.reprompt = other.reprompt;
        }

        // Keep earliest creation date and latest revision date
        if let Some(other_created) = &other.creation_date {
            if winner
                .creation_date
                .as_ref()
                .is_none_or(|w_created| other_created < w_created)
            {
                winner.creation_date = Some(other_created.clone());
            }
        }
        if let Some(other_rev) = &other.revision_date {
            if winner
                .revision_date
                .as_ref()
                .is_none_or(|w_rev| other_rev > w_rev)
            {
                winner.revision_date = Some(other_rev.clone());
            }
        }

        // A different password cannot supply the selected password’s revision date.
        for key in ["passwordRevisionDate", "autofillOnPageLoad"] {
            if key == "passwordRevisionDate" && winner.password.as_str() != other.password.as_str() {
                continue;
            }
            if !winner.raw_login_extra.contains_key(key) {
                if let Some(v) = other.raw_login_extra.get(key) {
                    if !v.is_null() {
                        winner.raw_login_extra.insert(key.to_string(), v.clone());
                    }
                }
            }
        }

        // Union URIs
        for uri in &other.uris {
            let key = canonical_uri_key(&uri.uri);
            if !key.is_empty() && seen_uris.insert(key) {
                winner.uris.push(uri.clone());
            }
        }

        // Union Passkeys by credentialId
        for cred in &other.fido2_credentials {
            if seen_passkeys.insert(cred.credential_id.clone()) {
                winner.fido2_credentials.push(cred.clone());
            }
        }

        // Merge TOTP: adopt if missing, upgrade bare Base32 to full otpauth:// if same secret,
        // or preserve differing TOTP as a hidden custom field "备用 TOTP" so zero 2FA secrets are lost
        match (&winner.totp, &other.totp) {
            (None, Some(o_totp)) => {
                winner.totp = Some(o_totp.clone());
                winner.normalized_totp_secret = other.normalized_totp_secret.clone();
            }
            (Some(w_totp), Some(o_totp)) => {
                let same_secret = winner.normalized_totp_secret.is_some()
                    && winner.normalized_totp_secret == other.normalized_totp_secret;
                if same_secret {
                    if !w_totp.as_str().to_ascii_lowercase().starts_with("otpauth://")
                        && o_totp.as_str().to_ascii_lowercase().starts_with("otpauth://")
                    {
                        winner.totp = Some(o_totp.clone());
                    }
                } else if !o_totp.is_empty() {
                    let backup_fp = ("备用 TOTP".to_string(), o_totp.as_str().to_string(), 1u8);
                    if seen_fields.insert(backup_fp) {
                        winner.fields.push(CustomField {
                            name: Some("备用 TOTP".to_string()),
                            value: Some(o_totp.clone()),
                            field_type: 1,
                            linked_id: None,
                            extra: serde_json::Map::new(),
                        });
                    }
                }
            }
            _ => {}
        }

        // Merge Notes losslessly without duplicating identical segments
        if let Some(other_notes) = &other.notes {
            let other_trimmed = other_notes.as_str().trim();
            if !other_trimmed.is_empty() {
                match &winner.notes {
                    None => {
                        winner.notes = Some(SecretString::from(other_trimmed));
                    }
                    Some(w_notes) => {
                        let w_trimmed = w_notes.as_str().trim();
                        if w_trimmed.is_empty() {
                            winner.notes = Some(SecretString::from(other_trimmed));
                        } else if !w_trimmed.contains(other_trimmed) {
                            let combined = format!("{w_trimmed}\n---\n{other_trimmed}");
                            winner.notes = Some(SecretString::from(combined));
                        }
                    }
                }
            }
        }

        // Preserve differing alternate login username (e.g. username + email dual-login) as a custom field
        let other_user_trimmed = other.username.trim();
        if !other_user_trimmed.is_empty()
            && other.normalized_username != winner.normalized_username
        {
            let alias_fp = (
                "备用登录名".to_string(),
                other_user_trimmed.to_string(),
                0u8,
            );
            if seen_fields.insert(alias_fp) {
                winner.fields.push(CustomField {
                    name: Some("备用登录名".to_string()),
                    value: Some(SecretString::from(other_user_trimmed)),
                    field_type: 0,
                    linked_id: None,
                    extra: serde_json::Map::new(),
                });
            }
        }

        // Union Custom Fields
        for field in &other.fields {
            let fp = (
                field.name.clone().unwrap_or_default(),
                field
                    .value
                    .as_ref()
                    .map(|v| v.as_str().to_string())
                    .unwrap_or_default(),
                field.field_type,
            );
            if seen_fields.insert(fp) {
                winner.fields.push(field.clone());
            }
        }

        // Union existing password history
        for hist in &other.password_history {
            if seen_history.insert(hist.password.as_str().to_string()) {
                winner.password_history.push(hist.clone());
            }
        }

        // Archive losing differing password into password_history during conflict resolution
        if archive_other_passwords
            && !other.password.is_empty()
            && other.password.as_str() != winner.password.as_str()
            && seen_history.insert(other.password.as_str().to_string())
        {
            winner.password_history.push(PasswordHistoryEntry {
                last_used_date: other
                    .revision_date
                    .clone()
                    .unwrap_or_else(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
                password: other.password.clone(),
            });
        }
    }
    normalize_password_history(winner);
}

/// Official Bitwarden clients store `passwordHistory` newest-first and keep only the first 5
/// entries whenever they save a cipher (the server does not limit it). Entries we append at the
/// end, or beyond 5, would therefore be silently dropped the next time the item is edited in an
/// official client.
pub const MAX_PASSWORD_HISTORY: usize = 5;
const OVERFLOW_HISTORY_FIELD_PREFIX: &str = "历史密码";

/// Sorts history newest-first and moves entries beyond `MAX_PASSWORD_HISTORY` into hidden custom
/// fields (`历史密码 <date>`), which official clients never truncate. Idempotent.
fn normalize_password_history(item: &mut VaultLoginItem) {
    let sort_key = |date: &str| chrono::DateTime::parse_from_rfc3339(date).ok();
    // Unparseable dates sort last (treated as oldest); ties keep their existing order.
    item.password_history
        .sort_by_key(|h| std::cmp::Reverse(sort_key(&h.last_used_date)));
    if item.password_history.len() <= MAX_PASSWORD_HISTORY {
        return;
    }
    for entry in item.password_history.split_off(MAX_PASSWORD_HISTORY) {
        let already_kept = item.fields.iter().any(|f| {
            f.field_type == 1
                && f.value
                    .as_ref()
                    .is_some_and(|v| v.as_str() == entry.password.as_str())
        });
        if already_kept {
            continue;
        }
        let date = entry
            .last_used_date
            .get(..10)
            .unwrap_or(&entry.last_used_date);
        item.fields.push(CustomField {
            name: Some(format!("{OVERFLOW_HISTORY_FIELD_PREFIX} {date}")),
            value: Some(entry.password.clone()),
            field_type: 1,
            linked_id: None,
            extra: serde_json::Map::new(),
        });
    }
}

#[derive(Clone)]
struct PasswordEval {
    score: u8,
    warning: Option<String>,
    suggestions: Vec<String>,
}

fn evaluate_password(item: &VaultLoginItem) -> Option<PasswordEval> {
    if item.password.is_empty() {
        return None;
    }

    let user_inputs: Vec<&str> = [
        item.username.as_str(),
        item.site_display.as_str(),
        item.name.as_str(),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect();

    let entropy = zxcvbn::zxcvbn(item.password.as_str(), &user_inputs);
    let score = u8::from(entropy.score());
    let (warning, suggestions) = match entropy.feedback() {
        Some(fb) => (
            fb.warning().map(localize_warning),
            fb.suggestions()
                .iter()
                .map(|s| localize_suggestion(*s))
                .collect(),
        ),
        None => (None, Vec::new()),
    };

    Some(PasswordEval {
        score,
        warning,
        suggestions,
    })
}

fn localize_warning(w: zxcvbn::feedback::Warning) -> String {
    use zxcvbn::feedback::Warning;
    match w {
        Warning::StraightRowsOfKeysAreEasyToGuess => "连续键盘字符非常容易被猜测".to_string(),
        Warning::ShortKeyboardPatternsAreEasyToGuess => "短键盘排列模式容易被猜测".to_string(),
        Warning::RepeatsLikeAaaAreEasyToGuess => "重复字符（如 aaa）容易被猜测".to_string(),
        Warning::RepeatsLikeAbcAbcAreOnlySlightlyHarderToGuess => {
            "重复片段（如 abcabc）安全性很低".to_string()
        }
        Warning::SequencesLikeAbcAreEasyToGuess => {
            "连续字母或数字序列（如 abc / 6543）容易被猜测".to_string()
        }
        Warning::RecentYearsAreEasyToGuess => "近期年份容易被猜测".to_string(),
        Warning::DatesAreOftenEasyToGuess => "日期格式容易被猜测".to_string(),
        Warning::ThisIsATop10Password => "属于全球前 10 位最常见弱密码".to_string(),
        Warning::ThisIsATop100Password => "属于全球前 100 位最常见弱密码".to_string(),
        Warning::ThisIsACommonPassword => "属于极常见弱密码".to_string(),
        Warning::ThisIsSimilarToACommonlyUsedPassword => "与常见弱密码高度相似".to_string(),
        Warning::AWordByItselfIsEasyToGuess => "单个常见词非常容易被猜测".to_string(),
        Warning::NamesAndSurnamesByThemselvesAreEasyToGuess => {
            "常见人名或姓氏容易被猜测".to_string()
        }
        Warning::CommonNamesAndSurnamesAreEasyToGuess => "常见姓名组合容易被猜测".to_string(),
    }
}

fn localize_suggestion(s: zxcvbn::feedback::Suggestion) -> String {
    use zxcvbn::feedback::Suggestion;
    match s {
        Suggestion::UseAFewWordsAvoidCommonPhrases => {
            "建议使用更长的随机密码或多个不相关词汇组合".to_string()
        }
        Suggestion::NoNeedForSymbolsDigitsOrUppercaseLetters => {
            "增加密码总长度比少量符号更有效".to_string()
        }
        Suggestion::AddAnotherWordOrTwo => "再增加若干随机字符以提高熵值".to_string(),
        Suggestion::CapitalizationDoesntHelpVeryMuch => "仅首字母大写无法显著提升安全性".to_string(),
        Suggestion::AllUppercaseIsAlmostAsEasyToGuessAsAllLowercase => {
            "全大写与全小写同样容易被字典破解".to_string()
        }
        Suggestion::ReversedWordsArentMuchHarderToGuess => "将常见词倒序拼写仍容易被破解".to_string(),
        Suggestion::PredictableSubstitutionsDontHelpVeryMuch => {
            "用 @ 替代 a 等常见替换难以抵御现代字典攻击".to_string()
        }
        Suggestion::UseALongerKeyboardPatternWithMoreTurns => "避免使用相邻键盘轨迹".to_string(),
        Suggestion::AvoidRepeatedWordsAndCharacters => "避免重复字符或重复词组".to_string(),
        Suggestion::AvoidSequences => "避免连续递增或递减的字母/数字".to_string(),
        Suggestion::AvoidRecentYears => "避免使用常见年份".to_string(),
        Suggestion::AvoidYearsThatAreAssociatedWithYou => "避免使用与个人相关的年份".to_string(),
        Suggestion::AvoidDatesAndYearsThatAreAssociatedWithYou => {
            "避免使用生日或纪念日等日期".to_string()
        }
    }
}

fn to_masked_dto(
    item: &VaultLoginItem,
    source_label: &str,
    strength_score: Option<u8>,
    password_fingerprint: Option<String>,
    passkeys: Vec<PasskeySummaryDto>,
    pin_key: Option<String>,
) -> MaskedItemDto {
    MaskedItemDto {
        pin_key,
        id: item.id.clone(),
        source_id: item.source_id.clone(),
        source_label: source_label.to_string(),
        source_kind: item.source_kind,
        is_from_primary: item.is_from_primary,
        is_organization_item: item.organization_id.is_some(),
        name: item.name.clone(),
        site_key: item.site_key.clone(),
        site_display: item.site_display.clone(),
        username: item.username.clone(),
        masked_password: item.password.masked_password(),
        password_fingerprint,
        password_length: item.password.char_len(),
        has_password: !item.password.is_empty(),
        has_totp: item.totp.is_some(),
        passkey_count: item.fido2_credentials.len(),
        passkeys,
        has_notes: item.notes.as_ref().is_some_and(|n| !n.is_empty()),
        notes_length: item.notes.as_ref().map(|n| n.char_len()).unwrap_or(0),
        custom_field_count: item.fields.len(),
        uris: item.uris.iter().map(|u| u.uri.clone()).collect(),
        folder_name: item.folder_name.clone(),
        favorite: item.favorite,
        revision_date: item.revision_date.clone(),
        creation_date: item.creation_date.clone(),
        password_revision_date: item
            .raw_login_extra
            .get("passwordRevisionDate")
            .and_then(serde_json::Value::as_str)
            .filter(|date| !item.password.is_empty() && chrono::DateTime::parse_from_rfc3339(date).is_ok())
            .map(str::to_owned),
        strength_score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{LoginUri, SourceKind};
    use crate::normalize::{normalize_single_uri, normalize_totp_secret};
    use crate::parsers::{parse_bitwarden_json_str, parse_csv_str, parse_onepassword_1pux_bytes};
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn find_masked<'a>(snap: &'a VaultSnapshotDto, id: &str) -> &'a MaskedItemDto {
        snap.items
            .iter()
            .find(|m| m.id == id)
            .expect("item id must exist in snapshot.items")
    }

    #[test]
    fn test_psl_and_special_uri_normalization() {
        // Collapses subdomains on standard registrable domains
        assert_eq!(
            normalize_single_uri("https://www.github.com/login"),
            Some(("domain:github.com".into(), "github.com".into()))
        );
        assert_eq!(
            normalize_single_uri("https://m.taobao.com/index.htm"),
            Some(("domain:taobao.com".into(), "taobao.com".into()))
        );
        // Public suffix list multi-part TLDs & multi-tenant suffixes
        assert_eq!(
            normalize_single_uri("https://shop.example.co.uk/auth"),
            Some(("domain:example.co.uk".into(), "example.co.uk".into()))
        );
        assert_eq!(
            normalize_single_uri("https://alice.github.io/app"),
            Some(("domain:alice.github.io".into(), "alice.github.io".into()))
        );
        assert_ne!(
            normalize_single_uri("https://alice.github.io"),
            normalize_single_uri("https://bob.github.io")
        );
        // Preserves IP + port and localhost + port separately
        assert_ne!(
            normalize_single_uri("http://192.168.1.10:8080"),
            normalize_single_uri("http://192.168.1.10:9000")
        );
        assert_ne!(
            normalize_single_uri("http://localhost:3000"),
            normalize_single_uri("http://localhost:8080")
        );
        // Preserves custom non-default port on domain
        assert_ne!(
            normalize_single_uri("https://nas.example.com:5001"),
            normalize_single_uri("https://nas.example.com:8443")
        );
        // Preserves androidapp:// package id
        assert_eq!(
            normalize_single_uri("androidapp://com.tencent.mm"),
            Some((
                "androidapp://com.tencent.mm".into(),
                "androidapp://com.tencent.mm".into()
            ))
        );
        // Fallback when URI list is empty
        let empty: Vec<LoginUri> = vec![];
        assert_eq!(
            crate::normalize::normalize_site(&empty, "  Router Admin "),
            ("name:router admin".into(), "Router Admin (无网址)".into())
        );
    }

    #[test]
    fn test_totp_normalization_equivalence() {
        let a = normalize_totp_secret("otpauth://totp/GitHub:alice?secret=jbsw-y3dp-ehpk3pxp=&issuer=GitHub");
        let b = normalize_totp_secret("JBSWY3DPEHPK3PXP");
        assert_eq!(a, Some("JBSWY3DPEHPK3PXP".to_string()));
        assert_eq!(a, b);
    }

    #[test]
    fn test_exact_duplicate_auto_merge_lossless_and_priority() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [{ "id": "f-1", "name": "Dev" }],
            "items": [
                {
                    "id": "bw-1",
                    "folderId": "f-1",
                    "type": 1,
                    "name": "GitHub",
                    "notes": "Main dev account",
                    "favorite": false,
                    "revisionDate": "2026-01-01T00:00:00Z",
                    "login": {
                        "uris": [{ "uri": "https://github.com/login", "match": 0 }],
                        "username": "Alice@Example.com",
                        "password": "Str0ng!Unique#Password99",
                        "totp": "JBSWY3DPEHPK3PXP",
                        "fido2Credentials": [{
                            "credentialId": "cred-abc",
                            "rpId": "github.com",
                            "userName": "alice"
                        }]
                    }
                },
                {
                    "id": "note-1",
                    "type": 2,
                    "name": "Recovery Codes",
                    "notes": "Keep safe",
                    "secureNote": { "type": 0 }
                }
            ]
        }"#;

        let apple_csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
GitHub,https://www.github.com/session,alice@example.com,Str0ng!Unique#Password99,Backup note from Apple,otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP\n";

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "src-bw", "bw.json", true).unwrap(),
        );
        session.add_parsed_file(
            parse_csv_str(apple_csv, SourceKind::AppleCsv, "src-ap", "apple.csv", false).unwrap(),
        );

        let snap = session.build_snapshot();
        assert_eq!(snap.total_login_items, 2);
        assert_eq!(snap.non_login_count, 1);
        assert_eq!(snap.exact_duplicate_groups.len(), 1);
        assert_eq!(snap.auto_mergeable_redundant_count, 1);
        assert_eq!(snap.conflict_groups.len(), 0);

        let merged = session.auto_merge_all_exact_duplicates();
        assert_eq!(merged, 1);
        assert_eq!(session.logins.len(), 1);

        let winner = &session.logins[0];
        assert!(winner.revision_date.is_some());
        assert_ne!(winner.revision_date.as_deref(), Some("2026-01-01T00:00:00Z"));
        // Winner must keep Passkey, upgrade TOTP to otpauth://, keep both URIs, merge both notes
        assert_eq!(winner.fido2_credentials.len(), 1);
        assert_eq!(winner.uris.len(), 2);
        assert!(winner.totp.as_ref().unwrap().as_str().starts_with("otpauth://"));
        let notes = winner.notes.as_ref().unwrap().as_str();
        assert!(notes.contains("Main dev account"));
        assert!(notes.contains("Backup note from Apple"));

        // Undo restores the 2 items
        assert!(session.undo());
        assert_eq!(session.logins.len(), 2);
    }

    #[test]
    fn test_n_way_conflict_resolution_archives_old_passwords() {
        let csv_a = "Title,URL,Username,Password,Notes,OTPAuth\n\
Example,https://example.com,user@test.com,OldPass#111,Note A,\n";
        let csv_b = "Title,URL,Username,Password,Notes,OTPAuth\n\
Example,https://www.example.com/signin,user@test.com,MidPass#222,Note B,otpauth://totp/Ex?secret=MFRGGZDFMZTWQ2LK\n";
        let csv_c = "Title,URL,Username,Password,Notes,OTPAuth\n\
Example,https://m.example.com,USER@test.com,NewPass#333!VeryStrong,Note C,\n";

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv_a, SourceKind::AppleCsv, "s1", "a.csv", false).unwrap(),
        );
        session.add_parsed_file(
            parse_csv_str(csv_b, SourceKind::OnePasswordCsv, "s2", "b.csv", false).unwrap(),
        );
        session.add_parsed_file(
            parse_csv_str(csv_c, SourceKind::AppleCsv, "s3", "c.csv", true).unwrap(),
        );

        let snap = session.build_snapshot();
        assert_eq!(snap.exact_duplicate_groups.len(), 0);
        assert_eq!(snap.conflict_groups.len(), 1);
        assert_eq!(snap.conflict_groups[0].item_ids.len(), 3);

        let group_id = snap.conflict_groups[0].group_id.clone();
        let winner_id = session
            .logins
            .iter()
            .find(|l| l.password.as_str() == "NewPass#333!VeryStrong")
            .unwrap()
            .id
            .clone();

        let removed = session
            .resolve_conflict_choose_winner(&group_id, &winner_id, true)
            .unwrap();
        assert_eq!(removed, 2);
        assert_eq!(session.logins.len(), 1);

        let winner = &session.logins[0];
        assert!(winner.revision_date.is_some());
        assert_eq!(winner.password.as_str(), "NewPass#333!VeryStrong");
        // Absorbed TOTP from s2, all 3 URIs, and archived both old passwords into password_history
        assert!(winner.totp.is_some());
        assert_eq!(winner.uris.len(), 3);
        assert_eq!(winner.password_history.len(), 2);
    }

    #[test]
    fn test_passkey_only_empty_password_never_auto_merged() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "pk-1",
                    "type": 1,
                    "name": "Google Passkey 1",
                    "login": {
                        "uris": [{ "uri": "https://accounts.google.com" }],
                        "username": "alice@gmail.com",
                        "password": "",
                        "fido2Credentials": [{ "credentialId": "cred-1" }]
                    }
                },
                {
                    "id": "pk-2",
                    "type": 1,
                    "name": "Google Passkey 2",
                    "login": {
                        "uris": [{ "uri": "https://google.com" }],
                        "username": "alice@gmail.com",
                        "password": "",
                        "fido2Credentials": [{ "credentialId": "cred-2" }]
                    }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );
        let snap = session.build_snapshot();
        // Must NOT be auto-merged; must require user review in conflict view
        assert_eq!(snap.exact_duplicate_groups.len(), 0);
        assert_eq!(snap.conflict_groups.len(), 1);

        // If user merges them manually, BOTH Passkeys are preserved!
        let gid = snap.conflict_groups[0].group_id.clone();
        let winner_id = session.logins[0].id.clone();
        session
            .resolve_conflict_choose_winner(&gid, &winner_id, true)
            .unwrap();
        assert_eq!(session.logins[0].fido2_credentials.len(), 2);
    }

    #[test]
    fn test_security_audit_reuse_and_weak_passwords() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
SiteA,https://site-a.com,alice,password123,,\n\
SiteB,https://site-b.com,alice,password123,,\n\
SiteC,https://site-c.com,alice,X9!vQ2#mK8$pL5&rT7*wZ,,\n";

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "audit.csv", true).unwrap(),
        );
        let snap = session.build_snapshot();
        assert_eq!(snap.audit.reuse_groups.len(), 1);
        assert_eq!(snap.audit.reuse_groups[0].site_count, 2);
        assert_eq!(snap.audit.reused_item_count, 2);
        assert_eq!(snap.audit.weak_items.len(), 2);
    }

    #[test]
    fn test_1pux_parser() {
        let export_data = r#"{
            "accounts": [{
                "vaults": [{
                    "attrs": { "name": "Work" },
                    "items": [{
                        "categoryUuid": "001",
                        "favIndex": 1,
                        "createdAt": 1700000000,
                        "updatedAt": 1710000000,
                        "overview": {
                            "title": "Linear",
                            "url": "https://linear.app",
                            "urls": [{ "url": "https://linear.app/login" }],
                            "tags": ["Engineering"]
                        },
                        "details": {
                            "notesPlain": "SSO disabled",
                            "loginFields": [
                                { "designation": "username", "value": "dev@corp.io" },
                                { "designation": "password", "value": "K9$mP2!xV7#qL4@nR8" }
                            ],
                            "sections": [{
                                "fields": [{
                                    "title": "one-time password",
                                    "value": { "totp": "otpauth://totp/Linear?secret=JBSWY3DPEHPK3PXP" }
                                }]
                            }]
                        }
                    }]
                }]
            }]
        }"#;

        let mut buf = Vec::new();
        {
            let mut zip_writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            zip_writer
                .start_file("export.data", SimpleFileOptions::default())
                .unwrap();
            zip_writer.write_all(export_data.as_bytes()).unwrap();
            zip_writer.finish().unwrap();
        }

        let parsed = parse_onepassword_1pux_bytes(&buf, "s-1pux", "vault.1pux", false).unwrap();
        assert_eq!(parsed.logins.len(), 1);
        let item = &parsed.logins[0];
        assert_eq!(item.site_display, "linear.app");
        assert_eq!(item.username, "dev@corp.io");
        assert!(item.totp.is_some());
        assert_eq!(item.uris.len(), 2);
        assert_eq!(item.folder_name.as_deref(), Some("Engineering"));
        assert!(item.favorite);
    }

    #[test]
    fn test_encrypted_bitwarden_json_rejected() {
        let encrypted_json = r#"{ "encrypted": true, "items": [] }"#;
        let err = parse_bitwarden_json_str(encrypted_json, "s1", "enc.json", true)
            .err()
            .expect("should reject encrypted bitwarden json");
        assert!(err.to_string().contains("加密"));
    }

    #[test]
    fn test_same_site_same_password_username_alias_conflict_and_merge() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
member.example.tv,https://member.example.tv,alice_handle,SamePass!2026,Old username login,\n\
member.example.tv,https://member.example.tv/login,user@gmail.com,SamePass!2026,Email login,\n";

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "alias.csv", true).unwrap(),
        );

        let snap = session.build_snapshot();
        // Must NOT auto-merge; must surface as a UsernameAlias conflict group for manual decision
        assert_eq!(snap.exact_duplicate_groups.len(), 0);
        assert_eq!(snap.conflict_groups.len(), 1);
        assert_eq!(snap.conflict_groups[0].conflict_kind, ConflictKind::UsernameAlias);
        assert!(snap.conflict_groups[0].username.contains("alice_handle"));
        assert!(snap.conflict_groups[0].username.contains("user@gmail.com"));

        // Option A: Choose email entry as primary and merge -> preserves `alice_handle` as custom field "备用登录名"
        let gid = snap.conflict_groups[0].group_id.clone();
        let email_id = session
            .logins
            .iter()
            .find(|l| l.username == "user@gmail.com")
            .unwrap()
            .id
            .clone();
        let removed = session
            .resolve_conflict_choose_winner(&gid, &email_id, true)
            .unwrap();
        assert_eq!(removed, 1);
        assert_eq!(session.logins.len(), 1);
        let winner = &session.logins[0];
        assert_eq!(winner.username, "user@gmail.com");
        assert!(winner.fields.iter().any(|f| {
            f.name.as_deref() == Some("备用登录名")
                && f.value.as_ref().map(|v| v.as_str()) == Some("alice_handle")
        }));

        // Undo restores both, and Option B: keep all dismisses the conflict group
        assert!(session.undo());
        assert_eq!(session.logins.len(), 2);
        session.resolve_conflict_keep_all(&gid).unwrap();
        let snap2 = session.build_snapshot();
        assert_eq!(snap2.conflict_groups.len(), 0);
        assert_eq!(snap2.total_login_items, 2);
    }

    #[test]
    fn test_two_different_emails_not_flagged_and_blank_username_is_flagged() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
iforgot.apple.com,https://iforgot.apple.com,alice@163.com,SameStrongPass!99,,\n\
apple.com,https://apple.com,alice@gmail.com,SameStrongPass!99,,\n\
member.tvb.com,https://member.tvb.com,alice@gmail.com,TvbPass!11,,\n\
id.tvb.com,https://id.tvb.com,,TvbPass!22,,\n";

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "mixed.csv", true).unwrap(),
        );

        let snap = session.build_snapshot();
        // apple.com (two distinct emails) must NOT be flagged as a conflict!
        assert!(
            !snap
                .conflict_groups
                .iter()
                .any(|g| g.site_display == "apple.com"),
            "two distinct email accounts should not be flagged as alias conflict"
        );
        // tvb.com (blank username alongside named account on same domain) MUST be flagged!
        let tvb_group = snap
            .conflict_groups
            .iter()
            .find(|g| g.site_display == "tvb.com")
            .expect("blank-username entry on tvb.com should be flagged for review");
        assert_eq!(tvb_group.conflict_kind, ConflictKind::UsernameAlias);
        assert_eq!(tvb_group.item_ids.len(), 2);

        // Resolving blank-username group keeps the named account and absorbs the blank entry's URI
        let winner_id = session
            .logins
            .iter()
            .find(|l| l.username == "alice@gmail.com" && l.site_display == "tvb.com")
            .unwrap()
            .id
            .clone();
        let removed = session
            .resolve_conflict_choose_winner(&tvb_group.group_id, &winner_id, true)
            .unwrap();
        assert_eq!(removed, 1);
        let winner = session.logins.iter().find(|l| l.id == winner_id).unwrap();
        assert_eq!(winner.uris.len(), 2);
    }

    #[test]
    fn cloud_pins_survive_local_id_rotation_but_are_account_scoped() {
        let mut session = VaultSession::new();
        session.add_parsed_file(parse_csv_str(
            "Title,URL,Username,Password,Notes,OTPAuth\nA,https://a.test,user,pass1,,\n",
            SourceKind::AppleCsv, "s", "pins.csv", true,
        ).unwrap());
        session.logins[0].original_id = Some("remote".into());
        assert!(session.build_snapshot().items[0].pin_key.is_none());
        session.sources[0].cloud_account = Some("account-a".into());
        let key = session.build_snapshot().items[0].pin_key.clone().unwrap();
        session.logins[0].id = "new-id".into();
        assert_eq!(session.build_snapshot().items[0].pin_key.as_ref(), Some(&key));
        session.sources[0].cloud_account = Some("account-b".into());
        assert_ne!(session.build_snapshot().items[0].pin_key.as_ref(), Some(&key));
    }

    #[test]
    fn organize_items_is_atomic_and_undoes_as_one_step() {
        let mut session = VaultSession::new();
        session.add_parsed_file(parse_csv_str(
            "Title,URL,Username,Password,Notes,OTPAuth\nA,https://a.test,user,pass1,,\nB,https://b.test,user,pass2,,\nC,https://c.test,user,pass3,,\n",
            SourceKind::AppleCsv, "s", "batch.csv", true,
        ).unwrap());
        let ids: Vec<_> = session.logins.iter().map(|i| i.id.clone()).collect();
        let edit = |index: usize, folder: &str, favorite: bool| BatchOrganizeEdit {
            id: ids[index].clone(), old_folder: None, old_favorite: false, old_revision: None,
            folder: folder.into(), favorite,
        };
        assert_eq!(session.organize_items(vec![edit(0, "", false)]).unwrap(), 0);
        assert!(session.organize_items(vec![edit(0, "A", true), edit(0, "B", false)]).is_err());
        assert!(session.organize_items(vec![edit(0, "A", true), edit(1, " ", false)]).is_err());
        assert!(session.undo_stack.is_empty());
        assert!(!session.logins[0].favorite);
        assert_eq!(session.organize_items(vec![edit(0, "Work", true), edit(1, "", true), edit(2, "", false)]).unwrap(), 2);
        assert_eq!(session.undo_stack.len(), 1);
        assert!(session.logins[0].favorite && session.logins[1].favorite);
        assert_eq!(session.logins[0].folder_name.as_deref(), Some("Work"));
        assert!(session.logins[0].revision_date.is_some());
        assert_eq!(session.logins[0].revision_date, session.logins[1].revision_date);
        assert!(session.logins[2].revision_date.is_none());
        assert!(session.logins[0].password_history.is_empty());
        assert!(session.organize_items(vec![edit(2, "A", true), edit(1, "", false)]).is_err());
        assert!(!session.logins[2].favorite);
        assert!(session.undo());
        assert!(session.logins.iter().all(|i| !i.favorite && i.folder_name.is_none() && i.revision_date.is_none()));
    }

    #[test]
    fn test_update_and_delete_item_with_undo_and_password_history() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
GitHub,https://github.com,alice,OldWeakPass1,Initial note,\n";

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "edit.csv", true).unwrap(),
        );
        let id = session.logins[0].id.clone();

        session
            .update_item(
                &id,
                UpdateItemPatchDto {
                    name: "GitHub Enterprise".to_string(),
                    username: "alice@corp.com".to_string(),
                    password: Some("N3w!Str0ng#Passw0rd$2026".to_string()),
                    totp: Some("JBSWY3DPEHPK3PXP".to_string()),
                    notes: Some("Updated note".to_string()),
                    uris: vec![
                        "https://github.com".to_string(),
                        "https://gist.github.com".to_string(),
                    ],
                    folder_name: Some("Engineering".to_string()),
                    favorite: true,
                    remove_passkey_fingerprints: Vec::new(),
                },
            )
            .unwrap();

        let edited = &session.logins[0];
        assert_eq!(edited.name, "GitHub Enterprise");
        assert_eq!(edited.username, "alice@corp.com");
        assert_eq!(edited.password.as_str(), "N3w!Str0ng#Passw0rd$2026");
        assert_eq!(edited.password_history.len(), 1);
        assert_eq!(edited.password_history[0].password.as_str(), "OldWeakPass1");
        assert_eq!(edited.uris.len(), 2);
        assert!(edited.totp.is_some());
        assert_eq!(edited.folder_name.as_deref(), Some("Engineering"));
        assert!(edited.favorite);
        let snapshot = session.build_snapshot();
        let masked = find_masked(&snapshot, &id);
        assert!(masked.password_revision_date.is_some());
        assert!(session.reveal_item_secret(&id, false).unwrap().totp.is_none());
        assert!(session.reveal_item_secret(&id, true).unwrap().totp.is_some());
        assert!(masked.creation_date.is_none());

        let history = session.history_summaries(&id).unwrap();
        assert_eq!(history.len(), 1);
        assert!(!serde_json::to_string(&history).unwrap().contains("OldWeakPass1"));
        assert_eq!(session.history_password(&id, &history[0].token).unwrap().as_str(), "OldWeakPass1");
        assert!(session.history_password("other", &history[0].token).is_err());
        assert!(session.history_password(&id, "invalid").is_err());

        // Delete item -> 0 logins, Undo -> restores edited item, Undo again -> restores original
        session.delete_item(&id).unwrap();
        assert_eq!(session.logins.len(), 0);
        assert!(session.undo());
        assert_eq!(session.logins.len(), 1);
        assert_eq!(session.logins[0].name, "GitHub Enterprise");
        assert!(session.undo());
        assert_eq!(session.logins[0].name, "GitHub");

        // Batch delete (site delete) works atomically with single undo
        let removed = session.delete_items(&[id]).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(session.logins.len(), 0);
        assert!(session.undo());
        assert_eq!(session.logins.len(), 1);
    }

    #[test]
    fn test_commit_server_writeback_stamps_ids_and_invalidates_undo() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
Linear,https://linear.app,alice,NewPass!456,,\n\
Figma,https://figma.com,bob,AnotherPass!789,,\n";
        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "a.csv", true).unwrap(),
        );
        let local_id = session.logins[0].id.clone();
        let other_id = session.logins[1].id.clone();
        session.delete_item(&other_id).unwrap();
        assert!(!session.undo_stack.is_empty());

        session.commit_server_writeback(
            &[(
                local_id.clone(),
                "srv-new".to_string(),
                Some("f-1".to_string()),
            )],
            &[],
            &HashMap::from([(local_id.clone(), "2026-01-01T00:00:00Z".to_string())]),
        );

        let item = session.logins.iter().find(|l| l.id == local_id).unwrap();
        assert_eq!(item.revision_date.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(item.original_id.as_deref(), Some("srv-new"));
        assert_eq!(item.folder_id.as_deref(), Some("f-1"));
        // Checkpoints predate the server write (no server IDs); undoing into them would make the
        // next writeback re-create already-uploaded ciphers as duplicates.
        assert!(!session.undo());
        assert_eq!(session.logins[0].original_id.as_deref(), Some("srv-new"));
    }

    #[test]
    fn test_password_eval_cache_tracks_edits_and_stays_bounded() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
GitHub,https://github.com,alice,password,,\n";
        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "a.csv", true).unwrap(),
        );
        let id = session.logins[0].id.clone();
        let score_of = |s: &VaultSession| {
            let snap = s.build_snapshot();
            find_masked(&snap, &snap.site_clusters[0].item_ids[0]).strength_score
        };

        assert_eq!(score_of(&session), Some(0));
        // Cached path must return the same result
        assert_eq!(score_of(&session), Some(0));

        session.logins[0].password = SecretString::from("N3w!Str0ng#Passw0rd$2026-xq");
        assert_eq!(score_of(&session), Some(4));
        // Stale entry for the old password is evicted
        assert_eq!(session.password_eval_cache.borrow().len(), 1);

        session.delete_item(&id).unwrap();
        session.build_snapshot();
        assert!(session.password_eval_cache.borrow().is_empty());
    }

    #[test]
    fn test_merge_adopts_username_and_password_when_passkey_only_winner_chosen() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "pk-only",
                    "type": 1,
                    "name": "Google Passkey",
                    "login": {
                        "uris": [{ "uri": "https://google.com" }],
                        "username": "",
                        "password": "",
                        "fido2Credentials": [{ "credentialId": "cred-google-1" }]
                    }
                },
                {
                    "id": "pwd-full",
                    "type": 1,
                    "name": "Google Account",
                    "login": {
                        "uris": [{ "uri": "https://accounts.google.com" }],
                        "username": "alice@gmail.com",
                        "password": "RealPassword#2026"
                    }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );
        let snap = session.build_snapshot();
        assert_eq!(snap.conflict_groups.len(), 1);

        // Even if the user picks the Passkey-only / blank-username entry as winner,
        // username, password, AND Passkey must ALL be preserved!
        let gid = snap.conflict_groups[0].group_id.clone();
        let pk_winner_id = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("pk-only"))
            .unwrap()
            .id
            .clone();

        session
            .resolve_conflict_choose_winner(&gid, &pk_winner_id, true)
            .unwrap();
        assert_eq!(session.logins.len(), 1);
        let merged = &session.logins[0];
        assert_eq!(merged.username, "alice@gmail.com");
        assert_eq!(merged.password.as_str(), "RealPassword#2026");
        assert_eq!(merged.fido2_credentials.len(), 1);
        assert_eq!(merged.uris.len(), 2);
    }

    #[test]
    fn test_field_level_conflict_merge_old_username_plus_new_password() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "tvb-old",
                    "creationDate": "2024-01-01T00:00:00Z",
                    "type": 1,
                    "name": "member.tvb.com",
                    "revisionDate": "2025-01-01T00:00:00Z",
                    "login": {
                        "uris": [{ "uri": "https://member.tvb.com" }],
                        "username": "alice@gmail.com",
                        "passwordRevisionDate": "2025-01-01T00:00:00Z",
                        "password": "OldPassword#111"
                    }
                },
                {
                    "id": "tvb-reset",
                    "type": 1,
                    "name": "id.tvb.com",
                    "revisionDate": "2026-06-01T00:00:00Z",
                    "login": {
                        "uris": [{ "uri": "https://id.tvb.com/reset" }],
                        "username": "",
                        "passwordRevisionDate": "2026-05-01T00:00:00Z",
                        "password": "BrandNewResetPassword#999",
                        "fido2Credentials": [{ "credentialId": "cred-tvb-1" }]
                    }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );
        let snap = session.build_snapshot();
        assert_eq!(snap.conflict_groups.len(), 1);
        let gid = snap.conflict_groups[0].group_id.clone();

        let old_id = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("tvb-old"))
            .unwrap()
            .id
            .clone();
        let reset_id = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("tvb-reset"))
            .unwrap()
            .id
            .clone();

        // Pick old entry's name + username, reset entry's NEW password, and keep all Passkeys + URIs + archive old password
        let removed = session
            .resolve_conflict_with_selection(
                &gid,
                ConflictMergeSelectionDto {
                    included_item_ids: vec![old_id.clone(), reset_id.clone()],
                    base_item_id: old_id.clone(),
                    name_from_id: old_id.clone(),
                    username_from_id: old_id.clone(),
                    password_from_id: reset_id.clone(),
                    totp_from_id: None,
                    merge_metadata: true,
                },
            )
            .unwrap();

        assert_eq!(removed, 1);
        assert_eq!(session.logins.len(), 1);
        let merged = &session.logins[0];
        let snapshot = session.build_snapshot();
        let masked = find_masked(&snapshot, &merged.id);
        assert_eq!(masked.creation_date.as_deref(), Some("2024-01-01T00:00:00Z"));
        assert_eq!(masked.password_revision_date.as_deref(), Some("2026-05-01T00:00:00Z"));
        assert_eq!(merged.original_id.as_deref(), Some("tvb-old"));
        assert_eq!(merged.name, "member.tvb.com");
        assert_eq!(merged.username, "alice@gmail.com");
        assert_eq!(merged.password.as_str(), "BrandNewResetPassword#999");
        assert_eq!(merged.fido2_credentials.len(), 1);
        assert_eq!(merged.uris.len(), 2);
        assert_eq!(merged.password_history.len(), 1);
        assert_eq!(merged.password_history[0].password.as_str(), "OldPassword#111");
    }

    #[test]
    fn test_partial_group_merge_leaves_unchecked_account_untouched_and_preserves_backup_totp() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "g-alice",
                    "type": 1,
                    "name": "Google Alice",
                    "login": {
                        "uris": [{ "uri": "https://accounts.google.com" }],
                        "username": "alice@gmail.com",
                        "password": "AliceOldPassword!1",
                        "totp": "JBSWY3DPEHPK3PXP"
                    }
                },
                {
                    "id": "g-blank",
                    "type": 1,
                    "name": "google.com reset",
                    "login": {
                        "uris": [{ "uri": "https://google.com" }],
                        "username": "",
                        "password": "AliceNewPassword!2",
                        "totp": "MFRGGZDFMZTWQ2LK"
                    }
                },
                {
                    "id": "g-bob",
                    "type": 1,
                    "name": "Google Bob",
                    "login": {
                        "uris": [{ "uri": "https://google.com" }],
                        "username": "bob@gmail.com",
                        "password": "BobSeparatePassword!3"
                    }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );
        let snap = session.build_snapshot();
        assert_eq!(snap.conflict_groups.len(), 1);
        assert_eq!(snap.conflict_groups[0].item_ids.len(), 3);
        let gid = snap.conflict_groups[0].group_id.clone();

        let alice_id = session.logins.iter().find(|l| l.original_id.as_deref() == Some("g-alice")).unwrap().id.clone();
        let blank_id = session.logins.iter().find(|l| l.original_id.as_deref() == Some("g-blank")).unwrap().id.clone();

        // Merge ONLY Alice + Blank; Bob is unchecked and must remain completely untouched!
        let removed = session
            .resolve_conflict_with_selection(
                &gid,
                ConflictMergeSelectionDto {
                    included_item_ids: vec![alice_id.clone(), blank_id.clone()],
                    base_item_id: alice_id.clone(),
                    name_from_id: alice_id.clone(),
                    username_from_id: alice_id.clone(),
                    password_from_id: blank_id.clone(),
                    totp_from_id: Some(alice_id.clone()),
                    merge_metadata: true,
                },
            )
            .unwrap();

        assert_eq!(removed, 1);
        assert_eq!(session.logins.len(), 2);
        // Bob is still completely intact!
        let bob = session.logins.iter().find(|l| l.username == "bob@gmail.com").unwrap();
        assert_eq!(bob.password.as_str(), "BobSeparatePassword!3");
        // Alice has new password + archived old password + primary TOTP + backup TOTP hidden field!
        let alice = session.logins.iter().find(|l| l.username == "alice@gmail.com").unwrap();
        assert_eq!(alice.password.as_str(), "AliceNewPassword!2");
        assert_eq!(alice.totp.as_ref().unwrap().as_str(), "JBSWY3DPEHPK3PXP");
        assert!(alice.fields.iter().any(|f| {
            f.name.as_deref() == Some("备用 TOTP")
                && f.field_type == 1
                && f.value.as_ref().map(|v| v.as_str()) == Some("MFRGGZDFMZTWQ2LK")
        }));
    }

    #[test]
    fn test_same_site_same_totp_email_password_and_handle_passkey_merge() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "gh-pwd",
                    "type": 1,
                    "name": "Login",
                    "login": {
                        "uris": [{ "uri": "https://github.com/login" }],
                        "username": "alice@gmail.com",
                        "password": "StrongGitHubPassword!19",
                        "totp": "JBSWY3DPEHPK3PXP"
                    }
                },
                {
                    "id": "gh-pk",
                    "type": 1,
                    "name": "github.com",
                    "login": {
                        "uris": [{ "uri": "https://github.com" }],
                        "username": "alicehandle",
                        "password": "",
                        "totp": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP",
                        "fido2Credentials": [{ "credentialId": "cred-gh-1" }]
                    }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );
        let snap = session.build_snapshot();
        assert_eq!(snap.conflict_groups.len(), 1);
        assert_eq!(snap.conflict_groups[0].conflict_kind, ConflictKind::UsernameAlias);

        let pwd_id = session.logins.iter().find(|l| l.original_id.as_deref() == Some("gh-pwd")).unwrap().id.clone();
        let pk_id = session.logins.iter().find(|l| l.original_id.as_deref() == Some("gh-pk")).unwrap().id.clone();

        // Can merge via arbitrary "manual" group_id as well as detected group_id!
        let removed = session
            .resolve_conflict_with_selection(
                "manual",
                ConflictMergeSelectionDto {
                    included_item_ids: vec![pwd_id.clone(), pk_id.clone()],
                    base_item_id: pwd_id.clone(),
                    name_from_id: pk_id.clone(),
                    username_from_id: pwd_id.clone(),
                    password_from_id: pwd_id.clone(),
                    totp_from_id: Some(pk_id.clone()),
                    merge_metadata: true,
                },
            )
            .unwrap();

        assert_eq!(removed, 1);
        assert_eq!(session.logins.len(), 1);
        let merged = &session.logins[0];
        assert_eq!(merged.name, "github.com");
        assert_eq!(merged.username, "alice@gmail.com");
        assert_eq!(merged.password.as_str(), "StrongGitHubPassword!19");
        assert_eq!(merged.fido2_credentials.len(), 1);
        assert!(merged.totp.as_ref().unwrap().as_str().starts_with("otpauth://"));
        assert!(merged.fields.iter().any(|f| {
            f.name.as_deref() == Some("备用登录名")
                && f.value.as_ref().map(|v| v.as_str()) == Some("alicehandle")
        }));
    }

    #[test]
    fn test_watchtower_http_upgrade_2fa_detection_and_score() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
GitHub,http://github.com/login,alice,X9!vQ2#mK8$pL5&rT7*wZ,,\n\
NAS,http://192.168.1.5:5000,admin,X9!vQ2#mK8$pL5&rT7*wA,,\n\
Local,http://localhost:3000,dev,X9!vQ2#mK8$pL5&rT7*wB,,\n";

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "wt.csv", true).unwrap(),
        );
        let snap = session.build_snapshot();

        // Only public http://github.com is flagged; LAN IP & localhost are ignored
        assert_eq!(snap.audit.unsecured_items.len(), 1);
        assert_eq!(
            find_masked(&snap, &snap.audit.unsecured_items[0].item_id).site_display,
            "github.com"
        );

        // GitHub is known to support both 2FA & Passkey and currently has neither
        assert_eq!(snap.audit.missing_2fa_items.len(), 1);
        assert!(snap.audit.missing_2fa_items[0].supports_2fa);
        assert!(snap.audit.missing_2fa_items[0].supports_passkey);
        assert!(snap.audit.security_score < 100);

        // 1-click upgrade HTTP -> HTTPS resolves unsecured warning and supports undo
        let gh_id = snap.audit.unsecured_items[0].item_id.clone();
        let upgraded = session.upgrade_item_uris_to_https(&gh_id).unwrap();
        assert_eq!(upgraded, 1);
        let snap2 = session.build_snapshot();
        assert_eq!(snap2.audit.unsecured_items.len(), 0);
        assert!(snap2.audit.security_score >= snap.audit.security_score);

        assert!(session.undo());
        assert_eq!(session.build_snapshot().audit.unsecured_items.len(), 1);
    }

    #[test]
    fn test_watchtower_edge_cases_utf8_cgnat_dedup_batch_and_epoch() {
        // 1. Non-ASCII UTF-8 strings >= 8 bytes must never panic in is_public_http_uri
        assert!(!is_public_http_uri("登录地址测试字符串"));
        assert!(!is_public_http_uri("  登录地址测试  "));
        // 2. CGNAT / Tailscale, 0.0.0.0, IPv6 ULA/link-local, IPv4-mapped LAN must be ignored
        assert!(!is_public_http_uri("http://100.64.0.12:8080"));
        assert!(!is_public_http_uri("http://0.0.0.0:3000"));
        assert!(!is_public_http_uri("http://[::1]:8000"));
        assert!(!is_public_http_uri("http://[fe80::1]/admin"));
        assert!(!is_public_http_uri("http://[fd00::1234]/"));
        assert!(!is_public_http_uri("http://[::ffff:192.168.1.10]/"));
        assert!(!is_public_http_uri("http://nas:5000"));
        // 3. Public HTTP with leading whitespace & explicit :80 is detected & cleanly upgraded
        assert!(is_public_http_uri("  HTTP://example.com:80/login "));
        assert_eq!(
            upgrade_single_http_uri("  HTTP://example.com:80/login ").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            upgrade_single_http_uri("http://example.com").as_deref(),
            Some("https://example.com")
        );

        // 4. Duplicate HTTPS deduplication + empty-password 2FA skip + batch HTTPS upgrade + undo
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "i1",
                    "type": 1,
                    "name": "Example",
                    "login": {
                        "uris": [
                            { "uri": "  http://example.com:80/login" },
                            { "uri": "https://example.com/login", "match": 1 }
                        ],
                        "username": "alice",
                        "password": "StrongUniquePassword!91"
                    }
                },
                {
                    "id": "i2",
                    "type": 1,
                    "name": "Blog",
                    "login": {
                        "uris": [{ "uri": "http://blog.example.org" }],
                        "username": "alice",
                        "password": "StrongUniquePassword!92"
                    }
                },
                {
                    "id": "i3",
                    "type": 1,
                    "name": "GitHub OAuth Bookmark",
                    "login": {
                        "uris": [{ "uri": "https://github.com" }],
                        "username": "alice",
                        "password": ""
                    }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );
        let snap = session.build_snapshot();
        assert_eq!(snap.audit.unsecured_items.len(), 2);
        // Empty-password GitHub bookmark should NOT trigger missing_2fa warning
        assert_eq!(snap.audit.missing_2fa_items.len(), 0);

        let (items_upgraded, uris_upgraded) = session.upgrade_all_items_uris_to_https();
        assert_eq!(items_upgraded, 2);
        assert_eq!(uris_upgraded, 2);
        // i1 should have deduplicated http+https into a single https entry preserving match_type=1
        let i1 = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("i1"))
            .unwrap();
        assert_eq!(i1.uris.len(), 1);
        assert_eq!(i1.uris[0].uri, "https://example.com/login");
        assert_eq!(i1.uris[0].match_type, Some(serde_json::json!(1)));
        assert_eq!(session.build_snapshot().audit.unsecured_items.len(), 0);

        // Single undo restores both items at once
        assert!(session.undo());
        assert_eq!(session.build_snapshot().audit.unsecured_items.len(), 2);

        // 5. HIBP unchecked_password_count & session_epoch stale guard
        let (epoch, candidates) = session.collect_hibp_candidates();
        let checked_tokens: HashSet<String> =
            candidates.iter().map(|(tok, _)| tok.clone()).collect();
        assert!(session.apply_breach_results(epoch, HashMap::new(), checked_tokens));
        assert_eq!(session.build_snapshot().audit.unchecked_password_count, 0);

        // Editing i1 password makes 1 password unchecked until next scan
        let i1_id = session.logins[0].id.clone();
        session
            .update_item(
                &i1_id,
                UpdateItemPatchDto {
                    name: "Example".to_string(),
                    username: "alice".to_string(),
                    password: Some("BrandNewUncheckedPassword!99".to_string()),
                    totp: None,
                    notes: None,
                    uris: vec!["https://example.com/login".to_string()],
                    folder_name: None,
                    favorite: false,
                    remove_passkey_fingerprints: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(session.build_snapshot().audit.unchecked_password_count, 1);

        // Clearing session bumps epoch so stale in-flight HIBP results are rejected
        session.clear();
        assert!(!session.apply_breach_results(epoch, HashMap::new(), HashSet::new()));
        assert!(session.build_snapshot().audit.breach_checked_at.is_none());
    }

    #[test]
    fn test_aegis_totp_batch_import_smart_match_apply_and_undo() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {
                    "id": "gh-1",
                    "type": 1,
                    "name": "GitHub",
                    "login": {
                        "uris": [{ "uri": "https://github.com/login" }],
                        "username": "alice@gmail.com",
                        "password": "StrongPassword!11"
                    }
                },
                {
                    "id": "cf-1",
                    "type": 1,
                    "name": "Cloudflare",
                    "login": {
                        "uris": [{ "uri": "https://dash.cloudflare.com" }],
                        "username": "ops@example.com",
                        "password": "StrongPassword!22",
                        "totp": "otpauth://totp/Cloudflare:ops@example.com?secret=MFRGGZDFMZTWQ2LK&issuer=Cloudflare"
                    }
                },
                {
                    "id": "aws-1",
                    "type": 1,
                    "name": "AWS Console",
                    "login": {
                        "uris": [{ "uri": "https://console.aws.amazon.com" }],
                        "username": "admin@example.com",
                        "password": "StrongPassword!33",
                        "totp": "OLDSECRET2345678"
                    }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );

        let aegis_txt = "\
otpauth://totp/GitHub:alice%40gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n\
otpauth://totp/Cloudflare:ops%40example.com?secret=MFRGGZDFMZTWQ2LK&issuer=Cloudflare\n\
otpauth://totp/AWS:admin%40example.com?secret=NBSWY3DPEB3W64TM&issuer=Amazon%20Web%20Services\n\
otpauth://totp/UnknownService:bob?secret=KRSXG5CTMVRXEZLU&issuer=UnknownService\n";

        let batch = totp_import::parse_totp_lines(aegis_txt, "aegis.txt");
        let preview = session.stage_totp_batch(batch);
        assert_eq!(preview.parsed_count, 4);

        let gh_row = preview.rows.iter().find(|r| r.issuer == "GitHub").unwrap();
        assert_eq!(gh_row.status, totp_import::TotpMatchStatus::ExactAttach);
        let cf_row = preview.rows.iter().find(|r| r.issuer == "Cloudflare").unwrap();
        assert_eq!(cf_row.status, totp_import::TotpMatchStatus::AlreadySame);
        let aws_row = preview
            .rows
            .iter()
            .find(|r| r.issuer == "Amazon Web Services")
            .unwrap();
        assert_eq!(aws_row.status, totp_import::TotpMatchStatus::Conflict);
        let unk_row = preview
            .rows
            .iter()
            .find(|r| r.issuer == "UnknownService")
            .unwrap();
        assert_eq!(unk_row.status, totp_import::TotpMatchStatus::Unmatched);

        let summary = session
            .apply_totp_imports(vec![
                TotpImportDecisionDto {
                    import_id: gh_row.import_id.clone(),
                    action: TotpImportActionKind::Attach,
                    target_item_id: gh_row.recommended_target_id.clone(),
                },
                TotpImportDecisionDto {
                    import_id: cf_row.import_id.clone(),
                    action: TotpImportActionKind::Skip,
                    target_item_id: None,
                },
                TotpImportDecisionDto {
                    import_id: aws_row.import_id.clone(),
                    action: TotpImportActionKind::AttachOverwrite,
                    target_item_id: aws_row.recommended_target_id.clone(),
                },
                TotpImportDecisionDto {
                    import_id: unk_row.import_id.clone(),
                    action: TotpImportActionKind::CreateNew,
                    target_item_id: None,
                },
            ])
            .unwrap();

        assert_eq!(summary.attached_count, 1);
        assert_eq!(summary.skipped_count, 1);
        assert_eq!(summary.overwritten_count, 1);
        assert_eq!(summary.created_count, 1);

        let gh = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("gh-1"))
            .unwrap();
        assert_eq!(
            gh.normalized_totp_secret.as_ref().map(|s| s.as_str()),
            Some("JBSWY3DPEHPK3PXP")
        );

        let aws = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("aws-1"))
            .unwrap();
        assert_eq!(
            aws.normalized_totp_secret.as_ref().map(|s| s.as_str()),
            Some("NBSWY3DPEB3W64TM")
        );
        // Old AWS TOTP must have been archived into hidden custom field "备用 TOTP"
        assert!(aws.fields.iter().any(|f| {
            f.name.as_deref() == Some("备用 TOTP")
                && f.value.as_ref().map(|v| v.as_str()) == Some("OLDSECRET2345678")
        }));

        // Single undo reverts entire TOTP batch atomically!
        assert!(session.undo());
        let gh_after_undo = session
            .logins
            .iter()
            .find(|l| l.original_id.as_deref() == Some("gh-1"))
            .unwrap();
        assert!(gh_after_undo.totp.is_none());
    }

    #[test]
    fn test_passkey_summary_and_selective_removal_with_undo() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [],
            "items": [{
                "id": "ms-1",
                "type": 1,
                "name": "Microsoft",
                "login": {
                    "uris": [{ "uri": "https://login.microsoft.com" }],
                    "username": "alice@hotmail.com",
                    "password": "StrongPassword!123",
                    "fido2Credentials": [
                        {
                            "credentialId": "cred-old-111122223333",
                            "rpId": "login.live.com",
                            "userName": "alice@hotmail.com",
                            "creationDate": "2024-05-01T10:00:00Z"
                        },
                        {
                            "credentialId": "cred-new-444455556666",
                            "rpId": "login.microsoft.com",
                            "userName": "alice@hotmail.com",
                            "creationDate": "2026-01-15T12:00:00Z"
                        }
                    ]
                }
            }]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap(),
        );
        let snap = session.build_snapshot();
        let masked = find_masked(&snap, &snap.site_clusters[0].item_ids[0]);
        assert_eq!(masked.passkeys.len(), 2);
        let old_fp = masked
            .passkeys
            .iter()
            .find(|p| p.rp_id.as_deref() == Some("login.live.com"))
            .unwrap()
            .credential_fingerprint
            .clone();

        session
            .update_item(
                &masked.id,
                UpdateItemPatchDto {
                    name: "Microsoft".to_string(),
                    username: "alice@hotmail.com".to_string(),
                    password: None,
                    totp: None,
                    notes: None,
                    uris: vec!["https://login.microsoft.com".to_string()],
                    folder_name: None,
                    favorite: false,
                    remove_passkey_fingerprints: vec![old_fp],
                },
            )
            .unwrap();

        let snap2 = session.build_snapshot();
        let after = find_masked(&snap2, &snap2.site_clusters[0].item_ids[0]);
        assert_eq!(after.passkey_count, 1);
        assert_eq!(after.passkeys.len(), 1);
        assert_eq!(after.passkeys[0].rp_id.as_deref(), Some("login.microsoft.com"));

        assert!(session.undo());
        let snap3 = session.build_snapshot();
        assert_eq!(
            find_masked(&snap3, &snap3.site_clusters[0].item_ids[0]).passkey_count,
            2
        );
    }

    #[test]
    fn test_snapshot_serializes_each_item_once_and_all_refs_resolve() {
        let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
GitHub,http://github.com,alice,password,,\n\
GitHub2,https://github.com,alice,password,,\n\
GitHub3,https://github.com,alice,Other!Pass99,,\n\
Gitlab,https://gitlab.com,bob,password,,\n";
        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(csv, SourceKind::AppleCsv, "s1", "a.csv", true).unwrap(),
        );
        let snap = session.build_snapshot();

        let ids: HashSet<&str> = snap.items.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids.len(), session.logins.len());
        assert_eq!(snap.items.len(), session.logins.len());

        let mut refs: Vec<&String> = Vec::new();
        snap.exact_duplicate_groups
            .iter()
            .for_each(|g| refs.extend(&g.item_ids));
        snap.conflict_groups
            .iter()
            .for_each(|g| refs.extend(&g.item_ids));
        snap.site_clusters
            .iter()
            .for_each(|g| refs.extend(&g.item_ids));
        snap.audit
            .reuse_groups
            .iter()
            .for_each(|g| refs.extend(&g.item_ids));
        refs.extend(snap.audit.weak_items.iter().map(|w| &w.item_id));
        refs.extend(snap.audit.unsecured_items.iter().map(|w| &w.item_id));
        refs.extend(snap.audit.missing_2fa_items.iter().map(|w| &w.item_id));
        assert!(!snap.exact_duplicate_groups.is_empty());
        assert!(!snap.audit.reuse_groups.is_empty());
        assert!(!snap.audit.unsecured_items.is_empty());
        assert!(refs.iter().all(|id| ids.contains(id.as_str())));
    }

    #[test]
    fn test_password_history_newest_first_capped_overflow_kept_in_hidden_fields() {
        let mut csv = String::from("Title,URL,Username,Password,Notes,OTPAuth\n");
        for i in 0..8 {
            csv.push_str(&format!("GitHub,https://github.com,alice,Pass-{i}!xyz,,\n"));
        }
        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_csv_str(&csv, SourceKind::AppleCsv, "s1", "a.csv", true).unwrap(),
        );
        for (i, item) in session.logins.iter_mut().enumerate() {
            item.revision_date = Some(format!("2026-01-0{}T00:00:00.000Z", i + 1));
        }
        let winner = session.logins[7].clone();
        let losers: Vec<VaultLoginItem> = session.logins[..7].to_vec();
        let mut merged = winner.clone();
        merge_into_winner(&mut merged, &losers, true);

        // Official clients keep only the first 5 entries (newest first) on save
        assert_eq!(merged.password_history.len(), MAX_PASSWORD_HISTORY);
        let dates: Vec<&str> = merged
            .password_history
            .iter()
            .map(|h| h.last_used_date.as_str())
            .collect();
        let mut sorted = dates.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(dates, sorted);
        assert_eq!(merged.password_history[0].password.as_str(), "Pass-6!xyz");

        // Nothing is lost: the 2 oldest passwords moved to hidden custom fields
        let overflow: Vec<&str> = merged
            .fields
            .iter()
            .filter(|f| {
                f.field_type == 1 && f.name.as_deref().is_some_and(|n| n.starts_with("历史密码"))
            })
            .filter_map(|f| f.value.as_ref().map(|v| v.as_str()))
            .collect();
        assert_eq!(overflow.len(), 2);
        assert!(overflow.contains(&"Pass-0!xyz") && overflow.contains(&"Pass-1!xyz"));

        // Idempotent: normalizing again must not duplicate overflow fields
        let before = merged.fields.len();
        normalize_password_history(&mut merged);
        assert_eq!(merged.fields.len(), before);
    }

    #[test]
    fn test_org_item_never_wins_over_personal_item() {
        let bw_json = r#"{
            "encrypted": false,
            "items": [
                { "id": "org-1", "type": 1, "name": "GitHub", "organizationId": "org-a",
                  "login": { "uris": [{ "uri": "https://github.com" }], "username": "alice", "password": "Same!Pass1",
                             "fido2Credentials": [{ "credentialId": "c1", "rpId": "github.com" }] } },
                { "id": "srv-1", "type": 1, "name": "GitHub", "organizationId": null,
                  "login": { "uris": [{ "uri": "https://github.com" }], "username": "alice", "password": "Same!Pass1" } }
            ]
        }"#;
        let mut session = VaultSession::new();
        session.add_parsed_file(parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap());
        let org_id = session
            .logins
            .iter()
            .find(|l| l.organization_id.is_some())
            .unwrap()
            .id
            .clone();
        let personal_id = session
            .logins
            .iter()
            .find(|l| l.organization_id.is_none())
            .unwrap()
            .id
            .clone();
        let snap = session.build_snapshot();
        assert!(find_masked(&snap, &org_id).is_organization_item);

        // Without the org rule the Passkey-bearing org item would win the exact-duplicate merge
        let mut auto = VaultSession::new();
        auto.add_parsed_file(parse_bitwarden_json_str(bw_json, "s1", "bw.json", true).unwrap());
        assert_eq!(auto.auto_merge_all_exact_duplicates(), 1);
        assert_eq!(auto.logins.len(), 1);
        assert!(auto.logins[0].organization_id.is_none());
        assert_eq!(auto.logins[0].fido2_credentials.len(), 1);

        // Manual selection with the org item as base is rejected while a personal item is included
        let gid = conflict_group_key(&session.logins[0]);
        let sel = |base: &str| ConflictMergeSelectionDto {
            included_item_ids: vec![org_id.clone(), personal_id.clone()],
            base_item_id: base.to_string(),
            name_from_id: base.to_string(),
            username_from_id: base.to_string(),
            password_from_id: base.to_string(),
            totp_from_id: None,
            merge_metadata: true,
        };
        assert!(session
            .resolve_conflict_with_selection(&gid, sel(&org_id))
            .is_err());
        assert!(session
            .resolve_conflict_with_selection(&gid, sel(&personal_id))
            .is_ok());
    }
}
