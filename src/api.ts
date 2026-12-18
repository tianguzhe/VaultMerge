import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  ConflictMergeSelection,
  BatchOrganizeEdit,
  ExportSummaryDto,
  LoginResponseDto,
  MaskedItemDto,
  MergeActionResultDto,
  RevealedSecretDto,
  SecurityAuditDto,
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

// ---------------------------------------------------------------------------
// Snapshot wire format: Rust serializes every masked item once in `items`, and groups / audit
// lists reference them by ID (embedding copies made a 2000-item snapshot ~1.2 MB per action).
// `hydrateSnapshot` rebuilds the view-model shape from ./types, so components keep reading
// `group.items` / `entry.item`, and all groups share the same item objects.
// ---------------------------------------------------------------------------
type WithItemIds<T> = Omit<T, "items"> & { itemIds: string[] };
type WithItemId<T> = Omit<T, "item"> & { itemId: string };
type AuditWire = Omit<
  SecurityAuditDto,
  "reuseGroups" | "weakItems" | "breachedItems" | "unsecuredItems" | "missing2faItems"
> & {
  reuseGroups: WithItemIds<SecurityAuditDto["reuseGroups"][number]>[];
  weakItems: WithItemId<SecurityAuditDto["weakItems"][number]>[];
  breachedItems: WithItemId<SecurityAuditDto["breachedItems"][number]>[];
  unsecuredItems: WithItemId<SecurityAuditDto["unsecuredItems"][number]>[];
  missing2faItems: WithItemId<SecurityAuditDto["missing2faItems"][number]>[];
};
type VaultSnapshotWire = Omit<
  VaultSnapshotDto,
  "exactDuplicateGroups" | "conflictGroups" | "siteClusters" | "audit"
> & {
  items: MaskedItemDto[];
  exactDuplicateGroups: WithItemIds<VaultSnapshotDto["exactDuplicateGroups"][number]>[];
  conflictGroups: WithItemIds<VaultSnapshotDto["conflictGroups"][number]>[];
  siteClusters: WithItemIds<VaultSnapshotDto["siteClusters"][number]>[];
  audit: AuditWire;
};
type WithSnapshotWire<T extends { snapshot: VaultSnapshotDto }> = Omit<T, "snapshot"> & {
  snapshot: VaultSnapshotWire;
};

function hydrateSnapshot(wire: VaultSnapshotWire): VaultSnapshotDto {
  const { items, exactDuplicateGroups, conflictGroups, siteClusters, audit, ...rest } = wire;
  const byId = new Map(items.map((item) => [item.id, item]));
  const resolve = (id: string): MaskedItemDto => {
    const item = byId.get(id);
    // A dangling reference means a backend bug; failing loudly beats rendering a partial group.
    if (!item) throw new Error(`快照数据不一致：引用了不存在的条目 ${id}`);
    return item;
  };
  const withItems = <T extends { itemIds: string[] }>({ itemIds, ...group }: T) => ({
    ...group,
    items: itemIds.map(resolve),
  });
  const withItem = <T extends { itemId: string }>({ itemId, ...entry }: T) => ({
    ...entry,
    item: resolve(itemId),
  });
  return {
    ...rest,
    exactDuplicateGroups: exactDuplicateGroups.map(withItems),
    conflictGroups: conflictGroups.map(withItems),
    siteClusters: siteClusters.map(withItems),
    audit: {
      ...audit,
      reuseGroups: audit.reuseGroups.map(withItems),
      weakItems: audit.weakItems.map(withItem),
      breachedItems: audit.breachedItems.map(withItem),
      unsecuredItems: audit.unsecuredItems.map(withItem),
      missing2faItems: audit.missing2faItems.map(withItem),
    },
  };
}

async function invokeSnapshot(
  cmd: string,
  args?: Record<string, unknown>
): Promise<VaultSnapshotDto> {
  return hydrateSnapshot(await invoke<VaultSnapshotWire>(cmd, args));
}

async function invokeWithSnapshot<T extends { snapshot: VaultSnapshotDto }>(
  cmd: string,
  args?: Record<string, unknown>
): Promise<T> {
  const res = await invoke<WithSnapshotWire<T>>(cmd, args);
  return { ...res, snapshot: hydrateSnapshot(res.snapshot) } as T;
}

export async function getSnapshot(): Promise<VaultSnapshotDto> {
  return invokeSnapshot("get_snapshot");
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
  return invokeSnapshot("import_vault_files", {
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
  return invokeWithSnapshot<TotpImportApplyResponseDto>("apply_totp_imports", {
    decisions,
  });
}

export async function removeSource(sourceId: string): Promise<VaultSnapshotDto> {
  return invokeSnapshot("remove_source", { sourceId });
}

export async function clearSession(): Promise<VaultSnapshotDto> {
  return invokeSnapshot("clear_session");
}

export async function autoMergeAllDuplicates(): Promise<MergeActionResultDto> {
  return invokeWithSnapshot<MergeActionResultDto>("auto_merge_all_duplicates");
}

export async function autoMergeDuplicateGroup(
  groupId: string
): Promise<MergeActionResultDto> {
  return invokeWithSnapshot<MergeActionResultDto>("auto_merge_duplicate_group", {
    groupId,
  });
}

export async function resolveConflictWithSelection(
  groupId: string,
  selection: ConflictMergeSelection
): Promise<MergeActionResultDto> {
  return invokeWithSnapshot<MergeActionResultDto>("resolve_conflict_with_selection", {
    groupId,
    selection,
  });
}

export async function resolveConflictKeepAll(
  groupId: string
): Promise<VaultSnapshotDto> {
  return invokeSnapshot("resolve_conflict_keep_all", { groupId });
}

export async function undoLastAction(): Promise<VaultSnapshotDto> {
  return invokeSnapshot("undo_last_action");
}

export async function updateItem(
  itemId: string,
  patch: UpdateItemPatch
): Promise<VaultSnapshotDto> {
  return invokeSnapshot("update_item", { itemId, patch });
}

export async function deleteItem(itemId: string): Promise<VaultSnapshotDto> {
  return invokeSnapshot("delete_item", { itemId });
}

export async function deleteItems(itemIds: string[]): Promise<VaultSnapshotDto> {
  return invokeSnapshot("delete_items", { itemIds });
}

export async function revealItemSecret(
  itemId: string, forEdit = false
): Promise<RevealedSecretDto> {
  return invoke<RevealedSecretDto>("reveal_item_secret", { itemId, forEdit });
}

export async function copyItemSecret(
  itemId: string,
  field: "username" | "password"
): Promise<number> {
  return invoke<number>("copy_item_secret", { itemId, field });
}

export async function exportBitwardenJson(
  outputPath: string
): Promise<ExportSummaryDto> {
  return invoke<ExportSummaryDto>("export_bitwarden_json", { outputPath });
}

export async function scanPasswordBreaches(): Promise<VaultSnapshotDto> {
  return invokeSnapshot("scan_password_breaches");
}

export async function upgradeItemToHttps(
  itemId: string
): Promise<VaultSnapshotDto> {
  return invokeSnapshot("upgrade_item_to_https", { itemId });
}

export async function upgradeAllItemsToHttps(): Promise<MergeActionResultDto> {
  return invokeWithSnapshot<MergeActionResultDto>("upgrade_all_items_to_https");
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

/**
 * The backend refuses to pull while local edits to pulled server items are not written back,
 * because the refresh would discard them. Pass `discardLocalChanges` only after the user agreed.
 */
export async function syncPull(
  discardLocalChanges = false
): Promise<SyncPullResponseDto> {
  return invokeWithSnapshot<SyncPullResponseDto>("sync_pull", {
    discardLocalChanges,
  });
}

export async function syncPreviewDiff(): Promise<SyncDiffPlanDto> {
  return invoke<SyncDiffPlanDto>("sync_preview_diff");
}

export async function syncExecuteWriteback(
  backupDir: string | null, backupPassword: string
): Promise<SyncWritebackResponseDto> {
  return invokeWithSnapshot<SyncWritebackResponseDto>("sync_execute_writeback", {
    backupDir, backupPassword,
  });
}

export async function syncRepairUriChecksums(
  backupDir: string | null, backupPassword: string
): Promise<SyncWritebackResponseDto> {
  return invokeWithSnapshot<SyncWritebackResponseDto>("sync_repair_uri_checksums", {
    backupDir, backupPassword,
  });
}

/** Restoring re-pulls afterwards; same pending-changes rule as `syncPull`. */
export async function syncRestoreTrash(
  serverIds: string[],
  discardLocalChanges = false
): Promise<SyncRestoreTrashResponseDto> {
  return invokeWithSnapshot<SyncRestoreTrashResponseDto>("sync_restore_trash", {
    serverIds,
    discardLocalChanges,
  });
}

export async function syncDisconnect(): Promise<SyncConnectionStatusDto> {
  return invoke<SyncConnectionStatusDto>("sync_disconnect");
}

export interface HistorySummary {
  token: string;
  lastUsedDate: string | null;
}

export function passwordHistory(itemId: string) {
  return invoke<HistorySummary[]>("password_history", { itemId });
}

export function revealHistoryPassword(itemId: string, token: string) {
  return invoke<string>("reveal_history_password", { itemId, token });
}

export function copyHistoryPassword(itemId: string, token: string) {
  return invoke<number>("copy_history_password", { itemId, token });
}

export function organizeItems(edits: BatchOrganizeEdit[]) {
  return invokeSnapshot("organize_items", { edits });
}

export interface TotpCode {
  value: string;
  expiresAt: number;
}

export function showTotpCode(itemId: string) {
  return invoke<TotpCode>("show_totp_code", { itemId });
}

export function copyTotpCode(itemId: string, expiresAt: number) {
  return invoke<number>("copy_totp_code", { itemId, expiresAt });
}

export interface LockStatus {
  locked: boolean;
  available: boolean;
  minutes: number;
}

export const lockStatus = () => invoke<LockStatus>("lock_status");
export const lockNow = () => invoke<void>("lock_now");
export const unlockSession = () => invoke<void>("unlock_session");
export const sessionActivity = (minutes?: number) => invoke<void>("session_activity", { minutes });

export async function pickLocalVault(write: boolean) {
  const filters = [{ name: "VaultMerge 加密备份", extensions: ["vmvault"] }];
  if (write) return save({ title: "保存加密备份", defaultPath: "VaultMerge.vmvault", filters });
  const defaultPath = await invoke<string>("snapshot_directory").catch(() => undefined);
  const file = await open({ title: "打开加密备份", defaultPath, filters, multiple: false, directory: false });
  return typeof file === "string" ? file : null;
}

export const saveLocalVault = (path: string, password: string) =>
  invoke<void>("save_local_vault", { path, password });

export const openLocalVault = (path: string, password: string) =>
  invokeSnapshot("open_local_vault", { path, password });

export type VersionField = "password" | "totp" | "username" | "notes" | "folder" | "favorite";
export interface VersionRow {
  kind: "changed" | "backupOnly" | "currentOnly" | "ambiguous";
  itemId: string | null;
  revision: string | null;
  name: string;
  username: string;
  site: string;
  changes: string[];
  warning: string | null;
  fields: VersionField[];
}
export interface Comparison {
  digest: string;
  unchanged: number;
  rows: VersionRow[];
}
export const compareSnapshot = (path: string, password: string) =>
  invoke<Comparison>("compare_snapshot", { path, password });

export const restoreSnapshotField = (path: string, password: string, request: {
  digest: string; itemId: string; revision: string | null; field: VersionField;
}) => invokeSnapshot("restore_snapshot_field", { path, password, request });
