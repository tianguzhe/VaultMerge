import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Cloud,
  Download,
  FileUp,
  Globe,
  LayoutDashboard,
  Library,
  Lock,
  KeyRound,
  ShieldAlert,
  Trash2,
  Undo2,
} from "lucide-react";
import {
  autoMergeAllDuplicates,
  autoMergeDuplicateGroup,
  clearSession,
  deleteItem,
  deleteItems,
  exportBitwardenJson,
  getSnapshot,
  importVaultFiles,
  pickExportPath,
  removeSource,
  resolveConflictKeepAll,
  resolveConflictWithSelection,
  scanPasswordBreaches,
  syncGetStatus,
  undoLastAction,
  updateItem,
  organizeItems,
  upgradeAllItemsToHttps,
  upgradeItemToHttps,
} from "./api";
import type {
  ActiveTab,
  BatchOrganizeEdit,
  ConflictGroupDto,
  ConflictMergeSelection,
  MaskedItemDto,
  SourceKind,
  SyncConnectionStatusDto,
  UpdateItemPatch,
  VaultSnapshotDto,
} from "./types";
import { OverviewView } from "./components/OverviewView";
import { ImportPanel } from "./components/ImportPanel";
import { SyncPanel } from "./components/SyncPanel";
import { ConflictsDiffView } from "./components/ConflictsDiffView";
import type { VaultPreferences } from "./vaultBrowser";
import { SessionGate, type SessionControls } from "./components/SessionGate";
import { LocalVault } from "./components/LocalVault";
import { VaultBrowser } from "./components/VaultBrowser";
import { SiteClustersView } from "./components/SiteClustersView";
import { SecurityAuditView } from "./components/SecurityAuditView";
import { ItemEditModal } from "./components/ItemEditModal";

const EMPTY_SNAPSHOT: VaultSnapshotDto = {
  sources: [],
  totalLoginItems: 0,
  nonLoginCount: 0,
  exactDuplicateGroups: [],
  autoMergeableRedundantCount: 0,
  conflictGroups: [],
  siteClusters: [],
  audit: {
    securityScore: 100,
    reuseGroups: [],
    reusedItemCount: 0,
    weakItems: [],
    no2faHighRiskCount: 0,
    breachedItems: [],
    breachCheckedAt: null,
    checkedUniquePasswords: 0,
    uncheckedPasswordCount: 0,
    unsecuredItems: [],
    missing2faItems: [],
  },
  canUndo: false,
  undoDepth: 0,
  resolvedMergesCount: 0,
};

const DISCONNECTED_SYNC: SyncConnectionStatusDto = {
  connected: false,
  serverUrl: "",
  email: "",
  lastSyncedAt: null,
  pulledLoginCount: 0,
  pullActivity: null,
  orgSkippedCount: 0,
  undecryptableSkippedCount: 0,
  firstDecryptError: null,
  trashedItems: [],
  missingUriChecksumCount: 0,
};

interface ToastState {
  msg: string;
  kind: "info" | "success" | "error";
}

export function App() {
  const [preferences, setPreferences] = useState<VaultPreferences>({ pins: [], groups: [] });
  return <SessionGate>{controls =>
    <Workspace controls={controls} preferences={preferences} setPreferences={setPreferences} />
  }</SessionGate>;
}

function Workspace({ controls, preferences, setPreferences }: {
  controls: SessionControls;
  preferences: VaultPreferences;
  setPreferences: (next: VaultPreferences) => void;
}) {
  const [tab, setTab] = useState<ActiveTab>("overview");
  const [snapshot, setSnapshot] = useState<VaultSnapshotDto>(EMPTY_SNAPSHOT);
  const [snapshotVersion, setSnapshotVersion] = useState(0);
  const [syncConn, setSyncConn] =
    useState<SyncConnectionStatusDto>(DISCONNECTED_SYNC);
  const [editingItem, setEditingItem] = useState<MaskedItemDto | null>(null);
  const [manualMergeIds, setManualMergeIds] = useState<string[]>([]);
  const [working, setBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const busy = working || syncBusy;
  const [scanningBreaches, setScanningBreaches] = useState(false);

  const allLogins = useMemo(
    () => snapshot.siteClusters.flatMap((c) => c.items),
    [snapshot.siteClusters]
  );

  // Derive live manualMergeGroup from current snapshot so Edit/Delete never show stale items
  const manualMergeGroup = useMemo<ConflictGroupDto | null>(() => {
    if (manualMergeIds.length < 2) return null;
    const byId = new Map<string, MaskedItemDto>();
    for (const item of allLogins) {
      byId.set(item.id, item);
    }
    const items = manualMergeIds
      .map((id) => byId.get(id))
      .filter((it): it is MaskedItemDto => Boolean(it));
    if (items.length < 2) return null;
    const siteDisplays = Array.from(new Set(items.map((i) => i.siteDisplay)));
    const usernames = Array.from(
      new Set(items.map((i) => i.username.trim() || "（无用户名）"))
    );
    return {
      groupId: "manual",
      conflictKind: "username_alias",
      siteKey: items[0].siteKey,
      siteDisplay:
        siteDisplays.length === 1
          ? `手动合并 · ${siteDisplays[0]}`
          : `手动合并 (${siteDisplays.join(" + ")})`,
      username: usernames.join(" / "),
      items,
    };
  }, [manualMergeIds, allLogins]);
  const [toast, setToast] = useState<ToastState | null>(null);

  const applySnapshot = useCallback((next: VaultSnapshotDto) => {
    setSnapshot(next);
    setSnapshotVersion((v) => v + 1);
  }, []);

  const notify = useCallback(
    (msg: string, kind: "info" | "success" | "error" = "info") => {
      setToast({ msg, kind });
    },
    []
  );

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    getSnapshot()
      .then(applySnapshot)
      .catch(() => {
        // Fallback when previewed outside Tauri runtime
      });
    syncGetStatus()
      .then(setSyncConn)
      .catch(() => {});
  }, [applySnapshot]);

  /**
   * Runs a backend action under the shared busy flag and shows failures as an error toast.
   * Resolves to the action's result, or `undefined` if it failed (already reported).
   * `rethrow` lets callers such as the edit modal keep the dialog open on failure; those
   * callers show the error inline, so no toast is raised to avoid reporting it twice.
   */
  const runAction = useCallback(
    async <T,>(
      action: () => Promise<T>,
      opts: { errorPrefix?: string; rethrow?: boolean } = {}
    ): Promise<T | undefined> => {
      setBusy(true);
      try {
        return await action();
      } catch (e) {
        if (opts.rethrow) throw e;
        notify(`${opts.errorPrefix ?? ""}${String(e)}`, "error");
        return undefined;
      } finally {
        setBusy(false);
      }
    },
    [notify]
  );

  const handleImportPaths = useCallback(
    async (
      paths: string[],
      sourceKind: SourceKind | null,
      isPrimary: boolean
    ) => {
      const next = await runAction(() =>
        importVaultFiles(paths, sourceKind, isPrimary)
      );
      if (next === undefined) return;
      applySnapshot(next);
      notify(
        `成功导入 ${paths.length} 个文件，当前共 ${next.totalLoginItems} 条登录与 ${next.nonLoginCount} 条非登录项`,
        "success"
      );
    },
    [runAction, applySnapshot, notify]
  );

  const handleRemoveSource = useCallback(
    async (sourceId: string) => {
      const next = await runAction(() => removeSource(sourceId));
      if (next === undefined) return;
      applySnapshot(next);
      // Removing the cloud source disconnects on the backend; refresh so the UI matches.
      const status = await syncGetStatus().catch(() => DISCONNECTED_SYNC);
      const disconnected = syncConn.connected && !status.connected;
      setSyncConn(status);
      notify(
        disconnected
          ? "已移除云端数据源，并同时断开连接、擦除密钥（避免下次回写把整个云端库移入回收站）"
          : "已移除该数据源并重新计算查重结果",
        "info"
      );
    },
    [runAction, applySnapshot, notify, syncConn.connected]
  );

  const handleAutoMergeAll = useCallback(async () => {
    const res = await runAction(autoMergeAllDuplicates);
    if (res === undefined) return;
    applySnapshot(res.snapshot);
    notify(
      `已无损自动合并 ${res.mergedCount} 条完全重复项（支持随时撤销）`,
      "success"
    );
  }, [runAction, applySnapshot, notify]);

  const handleAutoMergeGroup = useCallback(
    async (groupId: string) => {
      const res = await runAction(() => autoMergeDuplicateGroup(groupId));
      if (res === undefined) return;
      applySnapshot(res.snapshot);
      notify(`已无损合并该组 ${res.mergedCount} 条重复副本`, "success");
    },
    [runAction, applySnapshot, notify]
  );

  const handleResolveWithSelection = useCallback(
    async (groupId: string, selection: ConflictMergeSelection) => {
      const res = await runAction(() =>
        resolveConflictWithSelection(groupId, selection)
      );
      if (res === undefined) return;
      applySnapshot(res.snapshot);
      if (groupId === "manual") {
        setManualMergeIds([]);
      }
      notify(
        `已按最终选定字段完成合并（清理 ${res.mergedCount} 条冗余${
          selection.mergeMetadata ? "，其余密码与 Passkey/URL 已无损归档保留" : ""
        }）`,
        "success"
      );
    },
    [runAction, applySnapshot, notify]
  );

  const handleOpenManualMerge = useCallback((items: MaskedItemDto[]) => {
    if (items.length < 2) return;
    setManualMergeIds(items.map((i) => i.id));
    setTab("conflicts");
  }, []);

  const handleResolveKeepAll = useCallback(
    async (groupId: string) => {
      const next = await runAction(() => resolveConflictKeepAll(groupId));
      if (next === undefined) return;
      applySnapshot(next);
      notify("已将该冲突组标记为分别保留", "info");
    },
    [runAction, applySnapshot, notify]
  );

  const handleUndo = useCallback(async () => {
    const next = await runAction(undoLastAction);
    if (next === undefined) return;
    applySnapshot(next);
    notify("已撤销上一步操作", "info");
  }, [runAction, applySnapshot, notify]);

  const handleSaveEditedItem = useCallback(
    async (itemId: string, patch: UpdateItemPatch) => {
      const next = await runAction(() => updateItem(itemId, patch), {
        rethrow: true,
      });
      if (next === undefined) return;
      applySnapshot(next);
      notify(`已更新「${patch.name}」（可随时撤销）`, "success");
    },
    [runAction, applySnapshot, notify]
  );

  const handleOrganize = useCallback(async (edits: BatchOrganizeEdit[]) => {
    const next = await runAction(() => organizeItems(edits), { rethrow: true });
    if (!next) return;
    applySnapshot(next);
    notify(`已整理 ${edits.length} 条登录记录，可一次撤销`, "success");
  }, [applySnapshot, notify, runAction]);

  const handleDeleteItem = useCallback(
    async (item: MaskedItemDto, rethrow = false) => {
      const next = await runAction(() => deleteItem(item.id), { rethrow });
      if (next === undefined) return;
      applySnapshot(next);
      notify(
        `已删除「${item.name}」（可点右上角「撤销」恢复；云端同步将移入回收站）`,
        "info"
      );
    },
    [runAction, applySnapshot, notify]
  );

  const handleDeleteItemsBatch = useCallback(
    async (itemIds: string[], label: string) => {
      if (itemIds.length === 0) return;
      const next = await runAction(() => deleteItems(itemIds));
      if (next === undefined) return;
      applySnapshot(next);
      notify(
        `已删除 ${label}（共 ${itemIds.length} 条，可点右上角「撤销」一键恢复；云端同步将移入回收站）`,
        "info"
      );
    },
    [runAction, applySnapshot, notify]
  );

  const handleClearSession = useCallback(async () => {
    const next = await runAction(clearSession);
    if (next === undefined) return;
    applySnapshot(next);
    setSyncConn(DISCONNECTED_SYNC);
    setPreferences({ pins: [], groups: [] });
    setManualMergeIds([]);
    setEditingItem(null);
    notify("已擦除 Rust 后端敏感内存、云端密钥并重置当前会话", "success");
  }, [runAction, applySnapshot, notify]);

  const handleScanBreaches = useCallback(async () => {
    setScanningBreaches(true);
    try {
      const next = await runAction(scanPasswordBreaches, {
        errorPrefix: "泄露密码检测失败: ",
      });
      if (next === undefined) return;
      applySnapshot(next);
      if (!next.audit.breachCheckedAt) {
        return;
      }
      const count = next.audit.breachedItems.length;
      if (count > 0) {
        notify(
          `检测完成（共匿名校验 ${next.audit.checkedUniquePasswords} 个唯一密码）：发现 ${count} 条已泄露密码，建议尽快修改`,
          "error"
        );
      } else {
        notify(
          `检测完成（共匿名校验 ${next.audit.checkedUniquePasswords} 个唯一密码）：未发现已泄露密码`,
          "success"
        );
      }
    } finally {
      setScanningBreaches(false);
    }
  }, [runAction, applySnapshot, notify]);

  const handleUpgradeToHttps = useCallback(
    async (item: MaskedItemDto) => {
      const next = await runAction(() => upgradeItemToHttps(item.id));
      if (next === undefined) return;
      applySnapshot(next);
      notify(
        `已将「${item.name}」的公网 HTTP 网址升级为 HTTPS（可随时撤销）`,
        "success"
      );
    },
    [runAction, applySnapshot, notify]
  );

  const handleUpgradeAllToHttps = useCallback(async () => {
    const res = await runAction(upgradeAllItemsToHttps);
    if (res === undefined) return;
    applySnapshot(res.snapshot);
    if (res.mergedCount > 0) {
      notify(
        `已将 ${res.mergedCount} 条记录的公网 HTTP 网址全部升级为 HTTPS（支持一键撤销）`,
        "success"
      );
    } else {
      notify("没有需要升级的公网 HTTP 网址", "info");
    }
  }, [runAction, applySnapshot, notify]);

  const handleExport = useCallback(async () => {
    const targetPath = await pickExportPath();
    if (!targetPath) return;

    const summary = await runAction(() => exportBitwardenJson(targetPath));
    if (summary === undefined) return;
    notify(
      `导出成功：${summary.exportedLogins} 条登录 + ${summary.exportedNonLogins} 条非登录 + ${summary.exportedFolders} 个文件夹${
        summary.permissionsRestricted ? "（已设置 0600 权限）" : ""
      }`,
      "success"
    );
  }, [runAction, notify]);

  const totalPendingIssues =
    snapshot.conflictGroups.length + snapshot.exactDuplicateGroups.length;
  const totalAuditFindings =
    snapshot.audit.reuseGroups.length +
    snapshot.audit.weakItems.length +
    snapshot.audit.breachedItems.length +
    snapshot.audit.unsecuredItems.length;

  useEffect(() => {
    if (editingItem || busy || !allLogins.length || (tab !== "overview" && tab !== "vault")) return;
    function shortcut(e: KeyboardEvent) {
      if (document.querySelector("dialog[open]")) return;
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== "k") return;
      e.preventDefault();
      setTab("vault");
      document.querySelector<HTMLInputElement>("#vault-search")?.select();
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [tab, editingItem, busy, allLogins.length]);

  const pageTitle: Record<ActiveTab, string> = {
    overview: "工作台概览",
    vault: "密码库",
    import: "多源密码库导入",
    sync: "云端直连同步",
    conflicts: "重复与冲突合并",
    clusters: "同站多账号聚合",
    audit: "Watchtower 安全瞭望台",
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <KeyRound size={19} />
          </div>
          <div>
            <div className="brand-title">VaultMerge</div>
            <div className="brand-sub">密码管理工作台</div>
          </div>
        </div>

        <nav className="nav-list" inert={syncBusy}>
          <span className="nav-group">工作区</span>
          <button
            className={`nav-item ${tab === "overview" ? "active" : ""}`}
            onClick={() => setTab("overview")}
          >
            <span className="nav-item-left">
              <LayoutDashboard size={16} />
              概览
            </span>
          </button>

          <button
            className={`nav-item ${tab === "vault" ? "active" : ""}`}
            onClick={() => setTab("vault")}
          >
            <span className="nav-item-left">
              <Library size={16} />
              密码库
            </span>
            {allLogins.length > 0 && <span className="nav-badge">{allLogins.length}</span>}
          </button>

          <span className="nav-group">数据管理</span>
          <button
            className={`nav-item ${tab === "import" ? "active" : ""}`}
            onClick={() => setTab("import")}
          >
            <span className="nav-item-left">
              <FileUp size={16} />
              多源导入
            </span>
            {snapshot.sources.length > 0 && (
              <span className="nav-badge">{snapshot.sources.length}</span>
            )}
          </button>

          <button
            className={`nav-item ${tab === "sync" ? "active" : ""}`}
            onClick={() => setTab("sync")}
          >
            <span className="nav-item-left">
              <Cloud size={16} />
              云端同步
            </span>
            {syncConn.connected && (
              <span className="nav-badge online">在线</span>
            )}
          </button>

          <span className="nav-group">整理与安全</span>
          <button
            className={`nav-item ${tab === "conflicts" ? "active" : ""}`}
            onClick={() => setTab("conflicts")}
          >
            <span className="nav-item-left">
              <AlertTriangle size={16} />
              重复与冲突
            </span>
            {totalPendingIssues > 0 && (
              <span
                className={`nav-badge ${
                  snapshot.conflictGroups.length > 0 ? "warn" : ""
                }`}
              >
                {totalPendingIssues}
              </span>
            )}
          </button>

          <button
            className={`nav-item ${tab === "clusters" ? "active" : ""}`}
            onClick={() => setTab("clusters")}
          >
            <span className="nav-item-left">
              <Globe size={16} />
              站点聚合
            </span>
            {snapshot.siteClusters.length > 0 && (
              <span className="nav-badge">{snapshot.siteClusters.length}</span>
            )}
          </button>

          <button
            className={`nav-item ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            <span className="nav-item-left">
              <ShieldAlert size={16} />
              Watchtower
            </span>
            {totalAuditFindings > 0 && (
              <span className="nav-badge danger">{totalAuditFindings}</span>
            )}
          </button>
        </nav>

        <div className="sidebar-footer">
          <LocalVault {...controls}
            canSave={snapshot.totalLoginItems + snapshot.nonLoginCount > 0}
            canOpen={!syncConn.connected && !snapshot.sources.length}
            onOpen={next => { applySnapshot(next); setTab(next.totalLoginItems ? "vault" : "overview"); }}
            busy={busy} notify={notify} />
          <div className="security-pill">
            <Lock size={13} />
            {syncConn.connected
              ? "端到端加密连接"
              : "本地工作区 · 离线模式"}
          </div>
          {(snapshot.sources.length > 0 || syncConn.connected) && (
            <button
              className="btn btn-danger btn-sm"
              onClick={handleClearSession}
              disabled={busy}
            >
              <Trash2 size={13} />
              清空内存并重置
            </button>
          )}
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            {pageTitle[tab]}
            {snapshot.totalLoginItems > 0 && (
              <span className="pill">
                {snapshot.totalLoginItems} 登录
                {snapshot.nonLoginCount > 0
                  ? ` · ${snapshot.nonLoginCount} 非登录`
                  : ""}
              </span>
            )}
          </div>

          <div className="topbar-actions">
            {snapshot.canUndo && (
              <button
                className="btn btn-sm"
                onClick={handleUndo}
                disabled={busy}
              >
                <Undo2 size={14} />
                撤销 ({snapshot.undoDepth})
              </button>
            )}

            <button
              className="btn btn-sm"
              onClick={handleExport}
              disabled={
                busy ||
                (snapshot.totalLoginItems === 0 && snapshot.nonLoginCount === 0)
              }
            >
              <Download size={14} />
              导出明文 JSON
            </button>
          </div>
        </header>

        <div className="content-scroll" key={tab}>
          {tab === "vault" && (
            <VaultBrowser
              preferences={preferences}
              onPreferences={setPreferences}
              duplicates={snapshot.exactDuplicateGroups}
              audit={snapshot.audit}
              onOrganize={handleOrganize}
              items={allLogins}
              onEdit={setEditingItem}
              onNotify={notify}
              onImport={() => setTab("import")}
              onSync={() => setTab("sync")}
              busy={busy}
            />
          )}

          {tab === "overview" && (
            <OverviewView
              onEdit={setEditingItem}
              snapshot={snapshot}
              onNavigate={setTab}
              onAutoMergeAll={handleAutoMergeAll}
              onExport={handleExport}
              busy={busy}
            />
          )}

          {tab === "import" && (
            <ImportPanel
              sources={snapshot.sources}
              allLogins={allLogins}
              onImportPaths={handleImportPaths}
              onRemoveSource={handleRemoveSource}
              onSnapshotUpdate={applySnapshot}
              onNotify={notify}
              busy={busy}
            />
          )}

          {tab === "sync" && (
            <SyncPanel
              busy={busy} setBusy={setSyncBusy}
              connection={syncConn}
              snapshotVersion={snapshotVersion}
              onConnectionChange={setSyncConn}
              onSnapshotUpdate={applySnapshot}
              onNotify={notify}
            />
          )}

          {tab === "conflicts" && (
            <ConflictsDiffView
              exactDuplicateGroups={snapshot.exactDuplicateGroups}
              autoMergeableRedundantCount={snapshot.autoMergeableRedundantCount}
              conflictGroups={snapshot.conflictGroups}
              manualMergeGroup={manualMergeGroup}
              onCancelManualMerge={() => setManualMergeIds([])}
              onAutoMergeAll={handleAutoMergeAll}
              onAutoMergeGroup={handleAutoMergeGroup}
              onResolveWithSelection={handleResolveWithSelection}
              onResolveKeepAll={handleResolveKeepAll}
              onEditItem={setEditingItem}
              onDeleteItem={handleDeleteItem}
              onNotify={notify}
              busy={busy}
            />
          )}

          {tab === "clusters" && (
            <SiteClustersView
              clusters={snapshot.siteClusters}
              onEditItem={setEditingItem}
              onDeleteItem={handleDeleteItem}
              onDeleteItemsBatch={handleDeleteItemsBatch}
              onManualMergeItems={handleOpenManualMerge}
              onNotify={notify}
              busy={busy}
            />
          )}

          {tab === "audit" && (
            <SecurityAuditView
              audit={snapshot.audit}
              totalLoginItems={snapshot.totalLoginItems}
              scanningBreaches={scanningBreaches}
              onScanBreaches={handleScanBreaches}
              onUpgradeToHttps={handleUpgradeToHttps}
              onUpgradeAllToHttps={handleUpgradeAllToHttps}
              onEditItem={setEditingItem}
              onDeleteItem={handleDeleteItem}
              onNotify={notify}
              busy={busy}
            />
          )}
        </div>
      </main>

      <ItemEditModal
        key={editingItem?.id}
        item={editingItem}
        onClose={() => setEditingItem(null)}
        onSave={handleSaveEditedItem}
        onDelete={item => handleDeleteItem(item, true)}
        busy={busy}
      />

      {toast && (
        <div className={`toast ${toast.kind}`}>
          <span>{toast.msg}</span>
        </div>
      )}
    </div>
  );
}

export default App;
