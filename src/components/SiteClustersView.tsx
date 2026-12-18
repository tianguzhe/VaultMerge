import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Folder,
  GitMerge,
  Globe,
  KeyRound,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import type { MaskedItemDto, SiteClusterDto } from "../types";
import { formatRevision, recentItems } from "../recentItems";
import { SecretCell, StrengthBadge } from "./SecretCell";
import { ItemRowActions } from "./ItemEditModal";

type SortMode = "count" | "alpha" | "recent";
const sortKey = "vaultmerge.siteSort";
const pageSize = 100;

function readSortMode(): SortMode {
  try {
    const saved = localStorage.getItem(sortKey);
    return saved === "recent" || saved === "alpha" ? saved : "count";
  } catch {
    return "count";
  }
}

interface SiteClustersViewProps {
  clusters: SiteClusterDto[];
  onEditItem: (item: MaskedItemDto) => void;
  onDeleteItem: (item: MaskedItemDto) => Promise<void>;
  onDeleteItemsBatch: (itemIds: string[], label: string) => Promise<void>;
  onManualMergeItems: (items: MaskedItemDto[]) => void;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  busy: boolean;
}

export function SiteClustersView({
  clusters,
  onEditItem,
  onDeleteItem,
  onDeleteItemsBatch,
  onManualMergeItems,
  onNotify,
  busy,
}: SiteClustersViewProps) {
  const [query, setQuery] = useState("");
  const [onlyMultiAccount, setOnlyMultiAccount] = useState(false);
  const [sortMode, setSortMode] = useState<SortMode>(readSortMode);
  const toolbar = useRef<HTMLDivElement>(null);
  const [limit, setLimit] = useState(pageSize);
  const [expandedKeys, setExpandedKeys] = useState<Record<string, boolean>>({});
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [confirmDeleteSiteKey, setConfirmDeleteSiteKey] = useState<string | null>(null);
  const [confirmBatchDelete, setConfirmBatchDelete] = useState(false);

  useEffect(() => {
    if (!confirmDeleteSiteKey) return;
    const t = window.setTimeout(() => setConfirmDeleteSiteKey(null), 3500);
    return () => window.clearTimeout(t);
  }, [confirmDeleteSiteKey]);

  useEffect(() => {
    if (!confirmBatchDelete) return;
    const t = window.setTimeout(() => setConfirmBatchDelete(false), 3500);
    return () => window.clearTimeout(t);
  }, [confirmBatchDelete]);

  const allItemsById = useMemo(() => {
    const map = new Map<string, MaskedItemDto>();
    for (const c of clusters) {
      for (const it of c.items) {
        map.set(it.id, it);
      }
    }
    return map;
  }, [clusters]);

  const activeSelectedItems = useMemo(
    () =>
      selectedIds
        .map((id) => allItemsById.get(id))
        .filter((it): it is MaskedItemDto => Boolean(it)),
    [selectedIds, allItemsById]
  );

  function resetList() {
    toolbar.current?.closest(".content-scroll")?.scrollTo(0, 0);
    setLimit(pageSize);
    setConfirmBatchDelete(false);
    setConfirmDeleteSiteKey(null);
  }

  function toggleSelect(id: string) {
    setConfirmBatchDelete(false);
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  }

  function handleStartManualMerge() {
    if (activeSelectedItems.length < 2) return;
    onManualMergeItems(activeSelectedItems);
    setSelectedIds([]);
  }

  const eligible = useMemo(
    () => onlyMultiAccount ? clusters.filter((c) => c.accountCount >= 2) : clusters,
    [clusters, onlyMultiAccount]
  );

  const recent = useMemo(
    () => sortMode === "recent" ? recentItems(eligible, query) : null,
    [eligible, query, sortMode]
  );

  const filtered = useMemo(() => {
    if (sortMode === "recent") return [];
    const q = query.trim().toLowerCase();
    const list = eligible.filter((c) => {
      if (!q) return true;
      if (c.siteDisplay.toLowerCase().includes(q)) return true;
      return c.items.some(
        (it) =>
          it.username.toLowerCase().includes(q) ||
          it.name.toLowerCase().includes(q) ||
          (it.folderName && it.folderName.toLowerCase().includes(q))
      );
    });
    if (sortMode === "alpha") {
      return [...list].sort((a, b) =>
        a.siteDisplay.localeCompare(b.siteDisplay)
      );
    }
    return list;
  }, [eligible, query, sortMode]);

  function toggleExpand(siteKey: string) {
    setExpandedKeys((prev) => ({ ...prev, [siteKey]: !prev[siteKey] }));
  }

  function renderItem(item: MaskedItemDto) {
    const isSelected = selectedIds.includes(item.id);
    return (
      <div
        key={item.id}
        className={`cluster-row ${isSelected ? "selected" : ""}`}
      >
        <input
          type="checkbox"
          checked={isSelected}
          onChange={() => toggleSelect(item.id)}
          title="勾选多条后可手动合并或批量删除"
          style={{ cursor: "pointer", margin: 0 }}
        />
        <div style={{ minWidth: 0 }}>
          {recent && (
            <div title={item.revisionDate ?? undefined} style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 3 }}>
              {formatRevision(item.revisionDate)}
            </div>
          )}
          <div style={{ fontSize: 13.5, fontWeight: 600, display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
            <span className="truncate" title={item.name}>
              {item.name}
            </span>
            {item.isFromPrimary && (
              <span className="pill pill-primary">主库</span>
            )}
          </div>
          <div
            className="mono truncate"
            style={{
              fontSize: 12.5,
              color: "var(--text-secondary)",
              marginTop: 3,
            }}
            title={item.username || "（无用户名）"}
          >
            {item.username || "（无用户名）"}
          </div>
          <div
            className="truncate"
            style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}
            title={item.sourceLabel}
          >
            {recent && item.siteDisplay + " · "}{item.sourceLabel}
          </div>
        </div>

        <SecretCell
          item={item}
          onNotify={onNotify}
          showNotesWhenRevealed={false}
        />

        <div className="cluster-row-right">
          <div className="cluster-badges">
            <StrengthBadge score={item.strengthScore} />
            {item.hasTotp && (
              <span className="pill pill-emerald" title="含 TOTP 2FA">
                <ShieldCheck size={11} /> 2FA
              </span>
            )}
            {item.passkeyCount > 0 && (
              <button
                type="button"
                className="pill pill-emerald"
                style={{ cursor: "pointer" }}
                onClick={() => onEditItem(item)}
                title={
                  (item.passkeys ?? []).length > 0
                    ? (item.passkeys ?? [])
                        .map(
                          (p, i) =>
                            `Passkey #${i + 1}: ${p.rpId || "未知域名"} · ${p.userName || "无账号"} · ID ${p.credentialIdShort}${
                              p.creationDate
                                ? ` · ${p.creationDate.slice(0, 16).replace("T", " ")}`
                                : ""
                            }`
                        )
                        .join("\n") + "\n（点击打开编辑弹窗管理或删除 Passkey）"
                    : "点击打开编辑弹窗管理或删除 Passkey"
                }
              >
                <KeyRound size={11} /> ×{item.passkeyCount}
              </button>
            )}
            {item.folderName && (
              <span className="pill" title={item.folderName}>
                <Folder size={11} /> {item.folderName}
              </span>
            )}
          </div>
          <ItemRowActions
            item={item}
            onEdit={onEditItem}
            onDelete={onDeleteItem}
            busy={busy}
          />
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div ref={toolbar} className="sticky-toolbar">
        <div style={{ position: "relative", flex: "1 1 240px", maxWidth: 400, minWidth: 180 }}>
          <Search
            size={14}
            color="var(--text-secondary)"
            style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", pointerEvents: "none" }}
          />
          <input
            className="input input-sm"
            style={{ width: "100%", paddingLeft: 30 }}
            placeholder="搜索域名、用户名、条目名称或文件夹..."
            value={query}
            onChange={(e) => {
              resetList();
              setQuery(e.target.value);
            }}
          />
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          {activeSelectedItems.length > 0 && (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <button
                className="btn btn-primary btn-sm"
                onClick={handleStartManualMerge}
                disabled={busy || activeSelectedItems.length < 2}
              >
                <GitMerge size={14} />
                合并选中 ({activeSelectedItems.length})
              </button>
              <button
                className="btn btn-danger btn-sm"
                onClick={async () => {
                  if (!confirmBatchDelete) {
                    setConfirmBatchDelete(true);
                    return;
                  }
                  setConfirmBatchDelete(false);
                  const ids = activeSelectedItems.map((i) => i.id);
                  setSelectedIds([]);
                  await onDeleteItemsBatch(ids, "选中的条目");
                }}
                disabled={busy}
              >
                <Trash2 size={13} />
                {confirmBatchDelete
                  ? `确认删除 ${activeSelectedItems.length} 条?`
                  : `批量删除 (${activeSelectedItems.length})`}
              </button>
              <button
                className="btn btn-icon"
                onClick={() => {
                  setSelectedIds([]);
                  setConfirmBatchDelete(false);
                }}
                title="清空勾选"
              >
                <X size={13} />
              </button>
            </div>
          )}

          <select
            className="input input-sm"
            value={sortMode}
            onChange={(e) => {
              resetList();
              setSortMode(e.target.value as SortMode);
              try {
                localStorage.setItem(sortKey, e.target.value);
              } catch {
                // Sorting still works when persistent storage is disabled.
              }
            }}
            aria-label="站点排序方式"
          >
            <option value="count">排序：冲突/多账号优先</option>
            <option value="recent">排序：最近修改（按条目）</option>
            <option value="alpha">排序：按域名 A-Z（删除不跳动）</option>
          </select>

          <label
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 6,
              fontSize: 12.5,
              color: "var(--text-secondary)",
              whiteSpace: "nowrap",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={onlyMultiAccount}
              onChange={(e) => {
                resetList();
                setOnlyMultiAccount(e.target.checked);
              }}
            />
            仅多账号（≥ 2）
          </label>
        </div>
      </div>

      {(recent ?? filtered).length === 0 ? (
        <div className="card empty-state">
          <Globe size={34} color="var(--text-secondary)" />
          <div style={{ fontSize: 14.5, fontWeight: 600, color: "var(--text-primary)" }}>
            {recent ? "没有匹配的登录条目" : "没有匹配的站点聚合结果"}
          </div>
          <div style={{ fontSize: 13 }}>
            请先导入密码库文件，或调整搜索筛选条件。
          </div>
        </div>
      ) : recent ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {recent.slice(0, limit).map(renderItem)}
          {recent.length > limit && (
            <button className="btn btn-sm" onClick={() => setLimit(limit + pageSize)}>
              加载更多（已显示 {limit} / {recent.length}）
            </button>
          )}
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {filtered.map((cluster) => {
            const isExpanded =
              expandedKeys[cluster.siteKey] ?? cluster.accountCount <= 3;
            const clusterSelectedItems = cluster.items.filter((it) =>
              selectedIds.includes(it.id)
            );

            return (
              <div key={cluster.siteKey} className="card" style={{ padding: 0, overflow: "hidden" }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    paddingRight: 14,
                    gap: 10,
                  }}
                >
                  <button
                    onClick={() => toggleExpand(cluster.siteKey)}
                    style={{
                      flex: 1,
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "13px 16px",
                      background: "transparent",
                      border: "none",
                      color: "var(--text-primary)",
                      cursor: "pointer",
                      textAlign: "left",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 9, minWidth: 0 }}>
                      {isExpanded ? (
                        <ChevronDown size={16} color="var(--text-secondary)" style={{ flexShrink: 0 }} />
                      ) : (
                        <ChevronRight size={16} color="var(--text-secondary)" style={{ flexShrink: 0 }} />
                      )}
                      <Globe size={15} color="var(--accent)" style={{ flexShrink: 0 }} />
                      <strong
                        className="truncate"
                        style={{ fontSize: 14.5 }}
                        title={cluster.siteDisplay}
                      >
                        {cluster.siteDisplay}
                      </strong>
                      <span className="pill">{cluster.accountCount} 条目</span>
                      {cluster.uniqueUsernames > 1 && (
                        <span className="pill pill-primary">
                          {cluster.uniqueUsernames} 个不同账号
                        </span>
                      )}
                      {cluster.hasConflicts && (
                        <span className="pill pill-amber">
                          <AlertTriangle size={11} /> 存在冲突
                        </span>
                      )}
                    </div>
                  </button>

                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                    {clusterSelectedItems.length >= 2 && (
                      <button
                        className="btn btn-primary btn-sm"
                        onClick={() => {
                          onManualMergeItems(clusterSelectedItems);
                          setSelectedIds([]);
                        }}
                        disabled={busy}
                      >
                        <GitMerge size={13} />
                        合并本组选中 ({clusterSelectedItems.length})
                      </button>
                    )}

                    <button
                      className="btn btn-danger btn-sm"
                      onClick={async () => {
                        if (confirmDeleteSiteKey !== cluster.siteKey) {
                          setConfirmDeleteSiteKey(cluster.siteKey);
                          return;
                        }
                        setConfirmDeleteSiteKey(null);
                        const ids = cluster.items.map((it) => it.id);
                        setSelectedIds((prev) =>
                          prev.filter((id) => !ids.includes(id))
                        );
                        await onDeleteItemsBatch(
                          ids,
                          `站点「${cluster.siteDisplay}」`
                        );
                      }}
                      disabled={busy}
                      title="一次性删除该站点下的全部条目（支持撤销，云端同步移入回收站）"
                    >
                      <Trash2 size={13} />
                      {confirmDeleteSiteKey === cluster.siteKey
                        ? `确认删除全部 ${cluster.accountCount} 条?`
                        : "删除整站"}
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <div
                    style={{
                      borderTop: "1px solid var(--border-subtle)",
                      padding: "12px 16px",
                      display: "flex",
                      flexDirection: "column",
                      gap: 10,
                      background: "var(--bg-elevated)",
                    }}
                  >
                    {cluster.items.map((item) => renderItem(item))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
