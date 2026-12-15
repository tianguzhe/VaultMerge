import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  ConflictMergeSelection,
  ExportSummaryDto,
  LoginResponseDto,
  MergeActionResultDto,
  RevealedSecretDto,
  SourceKind,
  SyncConnectionStatusDto,
  SyncDiffPlanDto,
  SyncPullResponseDto,
  SyncRestoreTrashResponseDto,
  SyncWritebackResponseDto,
  TotpImportApplyResponseDto,
  TotpImportDecisionDto,
  TotpImportPreviewDto,
  UpdateItemPatch,
  VaultSnapshotDto,
} from "./types";

export async function getSnapshot(): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("get_snapshot");
}

export async function pickVaultFiles(multiple: boolean): Promise<string[]> {
  const selected = await open({
    multiple,
    directory: false,
    title: multiple ? "选择要导入的密码库文件" : "选择主密码库文件",
    filters: [
      {
        name: "密码库导出文件",
        extensions: ["json", "csv", "1pux"],
      },
    ],
  });

  if (!selected) return [];
  return Array.isArray(selected) ? selected : [selected];
}

export async function pickExportPath(): Promise<string | null> {
  const target = await save({
    title: "导出去重后的 Bitwarden 标准 JSON",
    defaultPath: "vaultmerge-cleaned-bitwarden.json",
    filters: [
      {
        name: "Bitwarden JSON",
        extensions: ["json"],
      },
    ],
  });
  return target ?? null;
}

export async function importVaultFiles(
  paths: string[],
  sourceKind: SourceKind | null,
  isPrimary: boolean
): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("import_vault_files", {
    paths,
    sourceKind,
    isPrimary,
  });
}

export async function pickTotpFile(): Promise<string | null> {
  const selected = await open({
    multiple: false,
    directory: false,
    title: "选择 Aegis / 验证器导出的 otpauth:// 纯文本文件",
    filters: [
      {
        name: "otpauth 纯文本",
        extensions: ["txt", "uri", "list"],
      },
    ],
  });
  if (!selected) return null;
  return Array.isArray(selected) ? (selected[0] ?? null) : selected;
}

export async function previewTotpFile(
  path: string
): Promise<TotpImportPreviewDto> {
  return invoke<TotpImportPreviewDto>("preview_totp_file", { path });
}

export async function previewTotpText(
  content: string
): Promise<TotpImportPreviewDto> {
  return invoke<TotpImportPreviewDto>("preview_totp_text", { content });
}

export async function getTotpImportPreview(): Promise<TotpImportPreviewDto | null> {
  return invoke<TotpImportPreviewDto | null>("get_totp_import_preview");
}

export async function clearTotpImportPreview(): Promise<void> {
  return invoke<void>("clear_totp_import_preview");
}

export async function applyTotpImports(
  decisions: TotpImportDecisionDto[]
): Promise<TotpImportApplyResponseDto> {
  return invoke<TotpImportApplyResponseDto>("apply_totp_imports", {
    decisions,
  });
}

export async function removeSource(sourceId: string): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("remove_source", { sourceId });
}

export async function clearSession(): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("clear_session");
}

export async function autoMergeAllDuplicates(): Promise<MergeActionResultDto> {
  return invoke<MergeActionResultDto>("auto_merge_all_duplicates");
}

export async function autoMergeDuplicateGroup(
  groupId: string
): Promise<MergeActionResultDto> {
  return invoke<MergeActionResultDto>("auto_merge_duplicate_group", {
    groupId,
  });
}

export async function resolveConflictWithSelection(
  groupId: string,
  selection: ConflictMergeSelection
): Promise<MergeActionResultDto> {
  return invoke<MergeActionResultDto>("resolve_conflict_with_selection", {
    groupId,
    selection,
  });
}

export async function resolveConflictKeepAll(
  groupId: string
): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("resolve_conflict_keep_all", { groupId });
}

export async function undoLastAction(): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("undo_last_action");
}

export async function updateItem(
  itemId: string,
  patch: UpdateItemPatch
): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("update_item", { itemId, patch });
}

export async function deleteItem(itemId: string): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("delete_item", { itemId });
}

export async function deleteItems(itemIds: string[]): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("delete_items", { itemIds });
}

export async function revealItemSecret(
  itemId: string
): Promise<RevealedSecretDto> {
  return invoke<RevealedSecretDto>("reveal_item_secret", { itemId });
}

export async function copyItemSecret(
  itemId: string,
  field: "password" | "totp"
): Promise<number> {
  return invoke<number>("copy_item_secret", { itemId, field });
}

export async function exportBitwardenJson(
  outputPath: string
): Promise<ExportSummaryDto> {
  return invoke<ExportSummaryDto>("export_bitwarden_json", { outputPath });
}

export async function scanPasswordBreaches(): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("scan_password_breaches");
}

export async function upgradeItemToHttps(
  itemId: string
): Promise<VaultSnapshotDto> {
  return invoke<VaultSnapshotDto>("upgrade_item_to_https", { itemId });
}

export async function upgradeAllItemsToHttps(): Promise<MergeActionResultDto> {
  return invoke<MergeActionResultDto>("upgrade_all_items_to_https");
}

export async function pickBackupDirectory(): Promise<string | null> {
  const dir = await open({
    directory: true,
    multiple: false,
    title: "选择写前自动备份保存目录",
  });
  if (!dir) return null;
  return Array.isArray(dir) ? (dir[0] ?? null) : dir;
}

export async function syncGetStatus(): Promise<SyncConnectionStatusDto> {
  return invoke<SyncConnectionStatusDto>("sync_get_status");
}

export async function syncLogin(params: {
  serverUrl: string;
  email: string;
  masterPassword: string;
  twoFactorProvider: number | null;
  twoFactorToken: string | null;
}): Promise<LoginResponseDto> {
  return invoke<LoginResponseDto>("sync_login", params);
}

export async function syncPull(): Promise<SyncPullResponseDto> {
  return invoke<SyncPullResponseDto>("sync_pull");
}

export async function syncPreviewDiff(): Promise<SyncDiffPlanDto> {
  return invoke<SyncDiffPlanDto>("sync_preview_diff");
}

export async function syncExecuteWriteback(
  backupDir: string | null
): Promise<SyncWritebackResponseDto> {
  return invoke<SyncWritebackResponseDto>("sync_execute_writeback", {
    backupDir,
  });
}

export async function syncRepairUriChecksums(
  backupDir: string | null
): Promise<SyncWritebackResponseDto> {
  return invoke<SyncWritebackResponseDto>("sync_repair_uri_checksums", {
    backupDir,
  });
}

export async function syncRestoreTrash(
  serverIds: string[]
): Promise<SyncRestoreTrashResponseDto> {
  return invoke<SyncRestoreTrashResponseDto>("sync_restore_trash", {
    serverIds,
  });
}

export async function syncDisconnect(): Promise<SyncConnectionStatusDto> {
  return invoke<SyncConnectionStatusDto>("sync_disconnect");
}
