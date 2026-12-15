pub mod bitwarden;
pub mod breach;
pub mod crypto;
pub mod dedup;
pub mod export;
pub mod models;
pub mod normalize;
pub mod parsers;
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
#[tauri::command(async)]
fn get_snapshot(state: State<'_, AppState>) -> Result<VaultSnapshotDto, String> {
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
    {
        let mut conn_guard = state.sync_conn.lock().await;
        *conn_guard = None;
    }

    let mut guard = state.lock_session()?;
    guard.clear();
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
    state: State<'_, AppState>,
) -> Result<RevealedSecretDto, String> {
    let guard = state.lock_session()?;
    guard
        .reveal_item_secret(&item_id)
        .ok_or_else(|| "未找到该条目".to_string())
}

/// Copies password or TOTP directly from Rust into the OS clipboard without sending plaintext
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
            "password" => guard
                .get_item_password(&item_id)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "该条目没有密码".to_string())?,
            "totp" => {
                let item = guard
                    .logins
                    .iter()
                    .find(|l| l.id == item_id)
                    .ok_or_else(|| "未找到该条目".to_string())?;
                item.totp
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "该条目没有 TOTP 配置".to_string())?
            }
            _ => return Err("不支持的复制字段类型".to_string()),
        }
    };

    let mut clipboard =
        arboard::Clipboard::new().map_err(|e| format!("无法访问系统剪贴板: {e}"))?;
    clipboard
        .set_text(secret.as_str().to_string())
        .map_err(|e| format!("写入剪贴板失败: {e}"))?;

    let expected_gen = {
        let mut cb_guard = state
            .clipboard
            .lock()
            .map_err(|_| "剪贴板保护状态锁异常".to_string())?;
        cb_guard.generation = cb_guard.generation.wrapping_add(1);
        cb_guard.last_copied = Some(secret);
        cb_guard.generation
    };

    let cb_arc = Arc::clone(&state.clipboard);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(CLIPBOARD_CLEAR_SECS));
        clear_clipboard_if_matching(&cb_arc, Some(expected_gen));
    });

    Ok(CLIPBOARD_CLEAR_SECS)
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
        let mut session_guard = state.lock_session()?;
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
            let mut guard = state.sync_conn.lock().await;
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
    ensure_no_pending_changes(conn, &state, discard_local_changes.unwrap_or(false))?;
    let _sync = state.begin_sync()?;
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
fn resolve_backup_dir(backup_dir: Option<String>, app: &AppHandle) -> PathBuf {
    match backup_dir.filter(|s| !s.trim().is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => app
            .path()
            .app_local_data_dir()
            .unwrap_or_else(|_| std::env::temp_dir().join("vaultmerge"))
            .join("presync-backups"),
    }
}

#[tauri::command]
async fn sync_execute_writeback(
    backup_dir: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SyncWritebackResponseDto, String> {
    let resolved_backup_dir = resolve_backup_dir(backup_dir, &app);

    let mut conn_guard = state.sync_conn.lock().await;
    let conn = conn_guard
        .as_mut()
        .ok_or_else(|| "尚未连接 Bitwarden / Vaultwarden 服务器".to_string())?;
    let _sync = state.begin_sync()?;

    let result =
        bitwarden::execute_sync_writeback(conn, &state.session, &resolved_backup_dir).await?;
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
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SyncWritebackResponseDto, String> {
    let resolved_backup_dir = resolve_backup_dir(backup_dir, &app);

    let mut conn_guard = state.sync_conn.lock().await;
    let conn = conn_guard
        .as_mut()
        .ok_or_else(|| "尚未连接 Bitwarden / Vaultwarden 服务器".to_string())?;
    let _sync = state.begin_sync()?;

    let result = bitwarden::repair_missing_uri_checksums(conn, &resolved_backup_dir).await?;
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
    ensure_no_pending_changes(conn, &state, discard_local_changes.unwrap_or(false))?;
    let _sync = state.begin_sync()?;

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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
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
            delete_item,
            delete_items,
            upgrade_item_to_https,
            upgrade_all_items_to_https,
            reveal_item_secret,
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running VaultMerge");
}
