pub mod bitwarden;
pub mod breach;
pub mod crypto;
pub mod dedup;
pub mod export;
pub mod models;
pub mod normalize;
pub mod parsers;
mod totp;
mod local_vault;
mod versions;
mod session_lock;
pub mod totp_import;

use bitwarden::{
    BitwardenConnection, LoginAttemptOutcome, LoginResponseDto, RestoreTrashResultDto,
    SyncConnectionStatusDto, SyncDiffPlanDto, SyncWritebackResultDto,
};
use dedup::VaultSession;
use models::{
    ConflictMergeSelectionDto, ExportSummaryDto, RevealedSecretDto, SecretString, SourceKind,
    UpdateItemPatchDto, VaultSnapshotDto,
};
use totp_import::{TotpImportApplySummaryDto, TotpImportDecisionDto, TotpImportPreviewDto};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tauri::{AppHandle, Manager, State};

const CLIPBOARD_CLEAR_SECS: u64 = 30;

#[derive(Default)]
struct ClipboardGuard {
    generation: u64,
    last_copied: Option<SecretString>,
}

pub struct AppState {
    gate: Arc<session_lock::Gate>,
    session: Mutex<VaultSession>,
    clipboard: Arc<Mutex<ClipboardGuard>>,
    sync_conn: tauri::async_runtime::Mutex<Option<BitwardenConnection>>,
    /// True while a sync operation (pull / writeback / checksum repair / trash restore) runs.
    /// Those span many awaits without holding the session lock, so edits made meanwhile would be
    /// written against a stale plan or wiped by the commit/refresh at the end.
    sync_in_progress: AtomicBool,
}

/// Clears `sync_in_progress` when the sync command ends, including on error or panic.
struct SyncInProgressGuard<'a>(&'a AtomicBool);

impl Drop for SyncInProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            gate: Arc::new(session_lock::Gate::new(session_lock::authenticate(false))),
            session: Mutex::new(VaultSession::new()),
            clipboard: Arc::new(Mutex::new(ClipboardGuard::default())),
            sync_conn: tauri::async_runtime::Mutex::new(None),
            sync_in_progress: AtomicBool::new(false),
        }
    }
}

impl AppState {
    fn lock_session(&self) -> Result<MutexGuard<'_, VaultSession>, String> {
        self.session
            .lock()
            .map_err(|_| "会话状态锁异常".to_string())
            .and_then(|guard| {
                if self.gate.status().locked { Err("密码库已锁定".into()) } else { Ok(guard) }
            })
    }

    /// Lock for commands that modify the workspace. The flag is checked while holding the
    /// session lock, and `begin_sync` sets it under the same lock, so an edit is either fully
    /// before the sync takes its snapshot or rejected — never interleaved.
    fn lock_session_for_edit(&self) -> Result<MutexGuard<'_, VaultSession>, String> {
        let guard = self.lock_session()?;
        if self.sync_in_progress.load(Ordering::Acquire) {
            return Err("云端同步进行中，请等待完成后再修改工作区".to_string());
        }
        Ok(guard)
    }

    /// Call after acquiring `sync_conn` (which already serializes sync commands).
    fn begin_sync(&self) -> Result<SyncInProgressGuard<'_>, String> {
        let _session = self.lock_session()?;
        self.sync_in_progress.store(true, Ordering::Release);
        Ok(SyncInProgressGuard(&self.sync_in_progress))
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeActionResultDto {
    pub merged_count: usize,
    pub snapshot: VaultSnapshotDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpImportApplyResponseDto {
    pub summary: TotpImportApplySummaryDto,
    pub snapshot: VaultSnapshotDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPullResponseDto {
    pub connection: SyncConnectionStatusDto,
    pub snapshot: VaultSnapshotDto,
    /// Items of this account's previous pull kept after a reconnect (local edits, or no longer
    /// on the server); they appear in the diff preview for review.
    pub reconnect_kept_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncWritebackResponseDto {
    pub result: SyncWritebackResultDto,
    pub connection: SyncConnectionStatusDto,
    pub snapshot: VaultSnapshotDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRestoreTrashResponseDto {
    pub result: RestoreTrashResultDto,
    pub connection: SyncConnectionStatusDto,
    pub snapshot: VaultSnapshotDto,
}

// Commands that parse files or rebuild the snapshot use `command(async)`: Tauri v2 runs plain
// sync commands on the main thread, where seconds of zxcvbn / parsing work would freeze the UI.
// Cheap single-item commands (reveal / copy / TOTP preview state) stay synchronous.
#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
    // Unlock can remount the workspace before an earlier pull finishes.
    let _connection = state.sync_conn.lock().await;
    Ok(state.lock_session()?.build_snapshot())
}

#[tauri::command(async)]
fn import_vault_files(
    paths: Vec<String>,
    source_kind: Option<SourceKind>,
    is_primary: bool,
    state: State<'_, AppState>,
) -> Result<VaultSnapshotDto, String> {
    if paths.is_empty() {
        return Err("未选择任何导入文件".to_string());
    }

    let mut parsed_files = Vec::with_capacity(paths.len());
    for (idx, p) in paths.iter().enumerate() {
        let pb = PathBuf::from(p);
        let mark_primary = is_primary && idx == 0;
        let parsed = parsers::parse_vault_file(&pb, source_kind, mark_primary)
            .map_err(|e| format!("导入 {} 失败: {}", pb.display(), e))?;
        parsed_files.push(parsed);
    }

    let mut guard = state.lock_session_for_edit()?;
    for pf in parsed_files {
        guard.add_parsed_file(pf);
    }
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn preview_totp_file(
    path: String,
    state: State<'_, AppState>,
) -> Result<TotpImportPreviewDto, String> {
    let batch = totp_import::parse_totp_file(&PathBuf::from(&path))?;
    let mut guard = state.lock_session()?;
    Ok(guard.stage_totp_batch(batch))
}

#[tauri::command(async)]
fn preview_totp_text(
    mut content: String,
    state: State<'_, AppState>,
) -> Result<TotpImportPreviewDto, String> {
    use zeroize::Zeroize;
    let batch = totp_import::parse_totp_lines(&content, "粘贴的 otpauth:// 列表");
    content.zeroize();
    let mut guard = state.lock_session()?;
    Ok(guard.stage_totp_batch(batch))
}

#[tauri::command]
fn get_totp_import_preview(
    state: State<'_, AppState>,
) -> Result<Option<TotpImportPreviewDto>, String> {
    let guard = state.lock_session()?;
    Ok(guard.build_totp_import_preview())
}

#[tauri::command]
fn clear_totp_import_preview(state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.lock_session()?;
    guard.clear_pending_totp_batch();
    Ok(())
}

#[tauri::command(async)]
fn apply_totp_imports(
    decisions: Vec<TotpImportDecisionDto>,
    state: State<'_, AppState>,
) -> Result<TotpImportApplyResponseDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    let summary = guard.apply_totp_imports(decisions)?;
    let snapshot = guard.build_snapshot();
    Ok(TotpImportApplyResponseDto { summary, snapshot })
}

/// Removing the cloud source also disconnects: otherwise the live connection keeps a baseline
/// whose items are no longer in the session, and the next writeback would trash the whole vault.
#[tauri::command]
async fn remove_source(
    source_id: String,
    state: State<'_, AppState>,
) -> Result<VaultSnapshotDto, String> {
    let mut conn_guard = state.sync_conn.lock().await;
    let mut guard = state.lock_session_for_edit()?;
    guard.remove_source(&source_id);
    if conn_guard
        .as_ref()
        .is_some_and(|c| c.source_id.as_deref() == Some(source_id.as_str()))
    {
        *conn_guard = None;
    }
    Ok(guard.build_snapshot())
}

#[tauri::command]
async fn clear_session(state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
    clear_clipboard_if_matching(&state.clipboard, None);
    let mut conn_guard = state.sync_conn.lock().await;
    let mut guard = state.lock_session_for_edit()?;
    *conn_guard = None;
    guard.clear();
    state.gate.disarm();
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn auto_merge_all_duplicates(state: State<'_, AppState>) -> Result<MergeActionResultDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    let merged_count = guard.auto_merge_all_exact_duplicates();
    Ok(MergeActionResultDto {
        merged_count,
        snapshot: guard.build_snapshot(),
    })
}

#[tauri::command(async)]
fn auto_merge_duplicate_group(
    group_id: String,
    state: State<'_, AppState>,
) -> Result<MergeActionResultDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    let merged_count = guard.auto_merge_single_duplicate_group(&group_id);
    Ok(MergeActionResultDto {
        merged_count,
        snapshot: guard.build_snapshot(),
    })
}

#[tauri::command(async)]
fn resolve_conflict_with_selection(
    group_id: String,
    selection: ConflictMergeSelectionDto,
    state: State<'_, AppState>,
) -> Result<MergeActionResultDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    let merged_count = guard.resolve_conflict_with_selection(&group_id, selection)?;
    Ok(MergeActionResultDto {
        merged_count,
        snapshot: guard.build_snapshot(),
    })
}

#[tauri::command(async)]
fn resolve_conflict_keep_all(
    group_id: String,
    state: State<'_, AppState>,
) -> Result<VaultSnapshotDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    guard.resolve_conflict_keep_all(&group_id)?;
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn undo_last_action(state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    guard.undo();
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn update_item(
    item_id: String,
    patch: UpdateItemPatchDto,
    state: State<'_, AppState>,
) -> Result<VaultSnapshotDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    guard.update_item(&item_id, patch)?;
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn organize_items(
    edits: Vec<dedup::BatchOrganizeEdit>,
    state: State<'_, AppState>,
) -> Result<VaultSnapshotDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    guard.organize_items(edits)?;
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn delete_item(item_id: String, state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    guard.delete_item(&item_id)?;
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn delete_items(
    item_ids: Vec<String>,
    state: State<'_, AppState>,
) -> Result<VaultSnapshotDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    guard.delete_items(&item_ids)?;
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn upgrade_item_to_https(
    item_id: String,
    state: State<'_, AppState>,
) -> Result<VaultSnapshotDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    guard.upgrade_item_uris_to_https(&item_id)?;
    Ok(guard.build_snapshot())
}

#[tauri::command(async)]
fn upgrade_all_items_to_https(state: State<'_, AppState>) -> Result<MergeActionResultDto, String> {
    let mut guard = state.lock_session_for_edit()?;
    let (upgraded_items, _upgraded_uris) = guard.upgrade_all_items_uris_to_https();
    Ok(MergeActionResultDto {
        merged_count: upgraded_items,
        snapshot: guard.build_snapshot(),
    })
}

#[tauri::command]
fn reveal_item_secret(
    item_id: String,
    for_edit: Option<bool>,
    state: State<'_, AppState>,
) -> Result<RevealedSecretDto, String> {
    state.lock_session()?
        .reveal_item_secret(&item_id, for_edit.unwrap_or(false))
        .ok_or_else(|| "未找到该条目".to_string())
}

fn current_code(item_id: &str, state: &AppState) -> Result<totp::Code, String> {
    let guard = state.lock_session()?;
    let config = guard.logins.iter().find(|item| item.id == item_id)
        .and_then(|item| item.totp.as_ref()).ok_or("该条目没有 TOTP 配置")?;
    let now = chrono::Utc::now().timestamp().try_into().map_err(|_| "系统时间无效")?;
    totp::generate(config.as_str(), now).map_err(str::to_owned)
}

#[tauri::command]
fn show_totp_code(item_id: String, state: State<'_, AppState>) -> Result<totp::Code, String> {
    current_code(&item_id, &state)
}

#[tauri::command]
fn copy_totp_code(item_id: String, expires_at: u64, state: State<'_, AppState>) -> Result<u64, String> {
    let code = current_code(&item_id, &state)?;
    if code.expires_at != expires_at {
        return Err("验证码已过期，请重新查看".into());
    }
    let remaining = expires_at.saturating_sub(chrono::Utc::now().timestamp() as u64);
    if remaining < 2 {
        return Err("验证码即将过期，请等待下一期".into());
    }
    copy_for(SecretString::from(code.value), &state, remaining.min(CLIPBOARD_CLEAR_SECS))
}

#[tauri::command]
fn password_history(item_id: String, state: State<'_, AppState>) -> Result<Vec<dedup::HistorySummary>, String> {
    state.lock_session()?.history_summaries(&item_id)
}

#[tauri::command]
fn reveal_history_password(item_id: String, token: String, state: State<'_, AppState>) -> Result<String, String> {
    let secret = state.lock_session()?.history_password(&item_id, &token)?;
    Ok(secret.as_str().to_owned())
}

#[tauri::command]
fn copy_history_password(item_id: String, token: String, state: State<'_, AppState>) -> Result<u64, String> {
    let secret = state.lock_session()?.history_password(&item_id, &token)?;
    copy_protected(secret, &state)
}

/// Copies username or password directly from Rust into the OS clipboard without sending plaintext
/// to the WebView, then clears the clipboard after 30 seconds ONLY if it still matches.
#[tauri::command]
fn copy_item_secret(
    item_id: String,
    field: String,
    state: State<'_, AppState>,
) -> Result<u64, String> {
    let secret = {
        let guard = state.lock_session()?;
        match field.as_str() {
            "username" => guard
                .logins
                .iter()
                .find(|item| item.id == item_id && !item.username.trim().is_empty())
                .map(|item| SecretString::from(item.username.as_str()))
                .ok_or_else(|| "该条目没有用户名".to_string())?,
            "password" => guard
                .get_item_password(&item_id)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "该条目没有密码".to_string())?,
            _ => return Err("不支持的复制字段类型".to_string()),
        }
    };

    copy_protected(secret, &state)
}

fn copy_protected(secret: SecretString, state: &AppState) -> Result<u64, String> {
    copy_for(secret, state, CLIPBOARD_CLEAR_SECS)
}

fn copy_for(secret: SecretString, state: &AppState, seconds: u64) -> Result<u64, String> {
    let expected_gen = {
        let mut cb_guard = state.clipboard.lock().map_err(|_| "剪贴板保护状态锁异常".to_string())?;
        if state.gate.status().locked {
            return Err("密码库已锁定".into());
        }
        let mut clipboard =
            arboard::Clipboard::new().map_err(|e| format!("无法访问系统剪贴板: {e}"))?;
        clipboard
            .set_text(secret.as_str().to_string())
            .map_err(|e| format!("写入剪贴板失败: {e}"))?;
        cb_guard.generation = cb_guard.generation.wrapping_add(1);
        cb_guard.last_copied = Some(secret);
        cb_guard.generation
    };

    let cb_arc = Arc::clone(&state.clipboard);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        clear_clipboard_if_matching(&cb_arc, Some(expected_gen));
    });

    Ok(seconds)
}

fn clear_clipboard_if_matching(
    clipboard_state: &Arc<Mutex<ClipboardGuard>>,
    expected_gen: Option<u64>,
) {
    let secret_to_check = {
        let Ok(mut cb_guard) = clipboard_state.lock() else {
            return;
        };
        if let Some(gen) = expected_gen {
            if cb_guard.generation != gen {
                return;
            }
        }
        cb_guard.last_copied.take()
    };

    let Some(expected_secret) = secret_to_check else {
        return;
    };

    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        if let Ok(current) = clipboard.get_text() {
            if current == expected_secret.as_str() {
                let _ = clipboard.clear();
            }
        }
    }
}

#[tauri::command(async)]
fn export_bitwarden_json(
    output_path: String,
    state: State<'_, AppState>,
) -> Result<ExportSummaryDto, String> {
    let guard = state.lock_session()?;
    export::write_bitwarden_export_file(&guard, &PathBuf::from(output_path))
}

#[tauri::command]
async fn scan_password_breaches(state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
    let (epoch, candidates) = {
        let guard = state.lock_session()?;
        guard.collect_hibp_candidates()
    };
    let checked_tokens: std::collections::HashSet<String> =
        candidates.iter().map(|(tok, _)| tok.clone()).collect();
    let results = breach::check_passwords_hibp(candidates).await?;

    let mut guard = state.lock_session()?;
    guard.apply_breach_results(epoch, results, checked_tokens);
    Ok(guard.build_snapshot())
}

// ============================================================================
// Phase 2: Native Bitwarden / Vaultwarden Direct Sync Commands
// ============================================================================

/// Refuses (unless `discard_local_changes`) when un-written edits/merges on pulled server items
/// exist: the refresh replaces every server-sourced item and clears undo, so they would be lost.
fn ensure_no_pending_changes(
    conn: &BitwardenConnection,
    state: &AppState,
    discard_local_changes: bool,
) -> Result<(), String> {
    if discard_local_changes {
        return Ok(());
    }
    let pending = bitwarden::pending_server_change_count(conn, &*state.lock_session()?);
    if pending > 0 {
        return Err(format!(
            "本地有 {pending} 项针对云端条目的修改尚未回写，重新拉取会丢弃这些修改。请先回写，或确认放弃后再拉取。"
        ));
    }
    Ok(())
}

/// Returns `(status, snapshot, reconnect_kept_count)`.
async fn pull_and_refresh_session(
    conn: &mut BitwardenConnection,
    state: &AppState,
) -> Result<(SyncConnectionStatusDto, VaultSnapshotDto, usize), String> {
    let prev_source_id = conn.source_id.clone();
    let parsed = bitwarden::pull_sync(conn).await?;
    let connection = conn.status_dto();

    let (snapshot, kept) = {
        // A pull admitted before auto-lock must still commit the baseline and its
        // matching workspace together; new IPC requests are blocked by the gate.
        let mut session_guard = state.session.lock().map_err(|_| "会话状态锁异常")?;
        session_guard.add_parsed_file(parsed);
        let kept = match prev_source_id {
            // Re-pull on a live connection: the guard in the callers already ensured that no
            // un-written local work is lost by replacing the previous pull.
            Some(old_sid) => {
                session_guard.remove_source(&old_sid);
                0
            }
            // First pull of a new connection: reconcile with this account's pull from an
            // earlier connection instead of keeping two copies of every server cipher.
            None => bitwarden::reconcile_previous_cloud_source(conn, &mut session_guard),
        };
        (session_guard.build_snapshot(), kept)
    };

    Ok((connection, snapshot, kept))
}

#[tauri::command]
async fn sync_get_status(state: State<'_, AppState>) -> Result<SyncConnectionStatusDto, String> {
    let guard = state.sync_conn.lock().await;
    Ok(guard
        .as_ref()
        .map(BitwardenConnection::status_dto)
        .unwrap_or_else(bitwarden::disconnected_status))
}

#[tauri::command]
async fn sync_login(
    server_url: String,
    email: String,
    master_password: String,
    two_factor_provider: Option<u8>,
    two_factor_token: Option<String>,
    state: State<'_, AppState>,
) -> Result<LoginResponseDto, String> {
    let mut guard = state.sync_conn.lock().await;
    if guard.is_some() {
        return Err("已连接服务器，请先断开原连接".into());
    }
    let outcome = bitwarden::authenticate(
        &server_url,
        &email,
        master_password,
        two_factor_provider,
        two_factor_token,
    )
    .await?;

    match outcome {
        LoginAttemptOutcome::TwoFactorRequired {
            server_url,
            email,
            providers,
        } => Ok(LoginResponseDto {
            status: "two_factor_required".to_string(),
            two_factor_providers: providers,
            connection: SyncConnectionStatusDto {
                server_url,
                email,
                ..bitwarden::disconnected_status()
            },
        }),
        LoginAttemptOutcome::Authenticated(conn) => {
            let status_dto = conn.status_dto();
            if state.gate.status().locked {
                return Err("密码库已锁定，请解锁后重新连接".into());
            }
            *guard = Some(*conn);
            Ok(LoginResponseDto {
                status: "authenticated".to_string(),
                two_factor_providers: Vec::new(),
                connection: status_dto,
            })
        }
    }
}

#[tauri::command]
async fn sync_pull(
    discard_local_changes: Option<bool>,
    state: State<'_, AppState>,
) -> Result<SyncPullResponseDto, String> {
    let mut conn_guard = state.sync_conn.lock().await;
    let conn = conn_guard
        .as_mut()
        .ok_or_else(|| "尚未连接 Bitwarden / Vaultwarden 服务器".to_string())?;
    let _sync = state.begin_sync()?;
    ensure_no_pending_changes(conn, &state, discard_local_changes.unwrap_or(false))?;
    let (connection, snapshot, reconnect_kept_count) =
        pull_and_refresh_session(conn, &state).await?;
    Ok(SyncPullResponseDto {
        connection,
        snapshot,
        reconnect_kept_count,
    })
}

#[tauri::command]
async fn sync_preview_diff(state: State<'_, AppState>) -> Result<SyncDiffPlanDto, String> {
    let conn_guard = state.sync_conn.lock().await;
    let conn = conn_guard
        .as_ref()
        .ok_or_else(|| "尚未连接 Bitwarden / Vaultwarden 服务器".to_string())?;
    let session_guard = state.lock_session()?;
    Ok(bitwarden::compute_sync_diff(conn, &session_guard))
}

/// User-chosen backup directory, or `<app local data>/presync-backups` by default.
fn resolve_backup_dir(backup_dir: Option<String>, app: &AppHandle) -> Result<PathBuf, String> {
    Ok(match backup_dir.filter(|s| !s.trim().is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => app
            .path()
            .app_local_data_dir()
            .map_err(|_| "无法获取默认备份目录，请选择其他目录")?
            .join("presync-backups"),
    })
}

#[tauri::command]
async fn sync_execute_writeback(
    backup_dir: Option<String>,
    backup_password: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SyncWritebackResponseDto, String> {
    let backup_password = zeroize::Zeroizing::new(backup_password);
    let resolved_backup_dir = resolve_backup_dir(backup_dir, &app)?;

    let mut conn_guard = state.sync_conn.lock().await;
    let conn = conn_guard
        .as_mut()
        .ok_or_else(|| "尚未连接 Bitwarden / Vaultwarden 服务器".to_string())?;
    let _sync = state.begin_sync()?;

    let result =
        bitwarden::execute_sync_writeback(conn, &state.session, &resolved_backup_dir, backup_password).await?;
    let connection = conn.status_dto();
    let snapshot = state.lock_session()?.build_snapshot();

    Ok(SyncWritebackResponseDto {
        result,
        connection,
        snapshot,
    })
}

#[tauri::command]
async fn sync_repair_uri_checksums(
    backup_dir: Option<String>,
    backup_password: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SyncWritebackResponseDto, String> {
    let backup_password = zeroize::Zeroizing::new(backup_password);
    let resolved_backup_dir = resolve_backup_dir(backup_dir, &app)?;

    let mut conn_guard = state.sync_conn.lock().await;
    let conn = conn_guard
        .as_mut()
        .ok_or_else(|| "尚未连接 Bitwarden / Vaultwarden 服务器".to_string())?;
    let _sync = state.begin_sync()?;

    let result = bitwarden::repair_missing_uri_checksums(conn, &resolved_backup_dir, backup_password).await?;
    let connection = conn.status_dto();
    let snapshot = state.lock_session()?.build_snapshot();

    Ok(SyncWritebackResponseDto {
        result,
        connection,
        snapshot,
    })
}

#[tauri::command]
async fn sync_restore_trash(
    server_ids: Vec<String>,
    discard_local_changes: Option<bool>,
    state: State<'_, AppState>,
) -> Result<SyncRestoreTrashResponseDto, String> {
    let mut conn_guard = state.sync_conn.lock().await;
    let conn = conn_guard
        .as_mut()
        .ok_or_else(|| "尚未连接 Bitwarden / Vaultwarden 服务器".to_string())?;
    // Checked before restoring: the restore itself succeeds on the server, and the refresh that
    // follows is what would discard local work.
    let _sync = state.begin_sync()?;
    ensure_no_pending_changes(conn, &state, discard_local_changes.unwrap_or(false))?;

    let result = bitwarden::restore_trashed_ciphers(conn, server_ids).await?;
    let (connection, snapshot, _) = pull_and_refresh_session(conn, &state).await?;

    Ok(SyncRestoreTrashResponseDto {
        result,
        connection,
        snapshot,
    })
}

#[tauri::command]
async fn sync_disconnect(state: State<'_, AppState>) -> Result<SyncConnectionStatusDto, String> {
    let mut conn_guard = state.sync_conn.lock().await;
    *conn_guard = None;
    Ok(bitwarden::disconnected_status())
}

#[tauri::command]
fn lock_status(state: State<'_, AppState>) -> session_lock::LockStatus {
    state.gate.status()
}

#[tauri::command]
fn session_activity(minutes: Option<u32>, state: State<'_, AppState>) -> Result<(), String> {
    state.gate.activity(minutes)
}

#[tauri::command]
fn lock_now(state: State<'_, AppState>) -> Result<(), String> {
    state.gate.lock()?;
    clear_clipboard_if_matching(&state.clipboard, None);
    Ok(())
}

#[tauri::command]
async fn unlock_session(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || app.state::<AppState>().gate.unlock())
        .await.map_err(|_| "无法启动系统认证")?
}

// Argon2id in seal/read_version takes ~64 MiB and hundreds of ms, so it runs on the blocking
// pool instead of an async worker. The std session lock is only taken in synchronous
// statements before or after the await, never held across it.
#[tauri::command]
async fn save_local_vault(path: PathBuf, password: String, state: State<'_, AppState>) -> Result<(), String> {
    let password = zeroize::Zeroizing::new(password);
    let plaintext = local_vault::plaintext(&*state.lock_session()?)?;
    tauri::async_runtime::spawn_blocking(move || local_vault::seal(plaintext, &path, &password))
        .await.map_err(|_| "无法保存加密备份")?
}

#[tauri::command]
async fn open_local_vault(path: PathBuf, password: String, state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
    let password = zeroize::Zeroizing::new(password);
    let parsed = tauri::async_runtime::spawn_blocking(move || local_vault::read(&path, &password))
        .await.map_err(|_| "无法读取加密备份")??;
    let conn = state.sync_conn.lock().await;
    let mut guard = state.lock_session_for_edit()?;
    if conn.is_some() || !guard.sources.is_empty() || !guard.logins.is_empty() || !guard.non_logins.is_empty() || guard.build_totp_import_preview().is_some() {
        return Err("请在未连接服务器的空工作区打开加密备份".into());
    }
    guard.add_parsed_file(parsed);
    Ok(guard.build_snapshot())
}

#[tauri::command]
fn snapshot_directory(app: AppHandle) -> Result<PathBuf, String> {
    resolve_backup_dir(None, &app)
}

#[tauri::command]
async fn compare_snapshot(path: PathBuf, password: String, state: State<'_, AppState>) -> Result<versions::Comparison, String> {
    let password = zeroize::Zeroizing::new(password);
    let (backup, digest) = tauri::async_runtime::spawn_blocking(move || local_vault::read_version(&path, &password))
        .await.map_err(|_| "无法读取加密备份")??;
    let session = state.lock_session()?;
    Ok(versions::compare(&session, &backup.logins, digest))
}

#[tauri::command]
async fn restore_snapshot_field(path: PathBuf, password: String, request: versions::Restore, state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
    let password = zeroize::Zeroizing::new(password);
    let (backup, digest) = tauri::async_runtime::spawn_blocking(move || local_vault::read_version(&path, &password))
        .await.map_err(|_| "无法读取加密备份")??;
    let mut session = state.lock_session_for_edit()?;
    versions::restore(&mut session, &backup.logins, &digest, request)?;
    Ok(session.build_snapshot())
}

fn protected_handler<R: tauri::Runtime>(
    handler: impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static,
) -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    move |request| {
        let allowed = {
            let state = request.message.webview_ref().state::<AppState>();
            if state.gate.check() {
                clear_clipboard_if_matching(&state.clipboard, None);
            }
            state.gate.allows(request.message.command())
        };
        if !allowed {
            request.resolver.reject("密码库已锁定");
            return true;
        }
        handler(request)
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .setup(|app| {
            let state = app.state::<AppState>();
            if state.gate.status().available {
                let gate = Arc::downgrade(&state.gate);
                let clipboard = Arc::clone(&state.clipboard);
                std::thread::Builder::new().name("vault-idle".into()).spawn(move || loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let Some(gate) = gate.upgrade() else { break };
                    if gate.check() {
                        clear_clipboard_if_matching(&clipboard, None);
                    }
                })?;
            }
            Ok(())
        })
        .invoke_handler(protected_handler(tauri::generate_handler![
            lock_status,
            lock_now,
            unlock_session,
            session_activity,
            save_local_vault,
            open_local_vault,
            snapshot_directory,
            compare_snapshot,
            restore_snapshot_field,
            get_snapshot,
            import_vault_files,
            preview_totp_file,
            preview_totp_text,
            get_totp_import_preview,
            clear_totp_import_preview,
            apply_totp_imports,
            remove_source,
            clear_session,
            auto_merge_all_duplicates,
            auto_merge_duplicate_group,
            resolve_conflict_with_selection,
            resolve_conflict_keep_all,
            undo_last_action,
            update_item,
            organize_items,
            delete_item,
            delete_items,
            upgrade_item_to_https,
            upgrade_all_items_to_https,
            reveal_item_secret,
            show_totp_code,
            copy_totp_code,
            password_history,
            reveal_history_password,
            copy_history_password,
            copy_item_secret,
            export_bitwarden_json,
            scan_password_breaches,
            sync_get_status,
            sync_login,
            sync_pull,
            sync_preview_diff,
            sync_execute_writeback,
            sync_repair_uri_checksums,
            sync_restore_trash,
            sync_disconnect,
        ]))
        .run(tauri::generate_context!())
        .expect("error while running VaultMerge");
}
