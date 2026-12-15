import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cloud,
  CopyCheck,
  Download,
  FileUp,
  FolderArchive,
  Layers,
  Lock,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import type { ActiveTab, VaultSnapshotDto } from "../types";

interface OverviewViewProps {
  snapshot: VaultSnapshotDto;
  onNavigate: (tab: ActiveTab) => void;
  onAutoMergeAll: () => void;
  onExport: () => void;
  busy: boolean;
}

export function OverviewView({
  snapshot,
  onNavigate,
  onAutoMergeAll,
  onExport,
  busy,
}: OverviewViewProps) {
  const hasData = snapshot.totalLoginItems > 0 || snapshot.nonLoginCount > 0;
  const multiAccountSites = snapshot.siteClusters.filter(
    (c) => c.accountCount >= 2
  ).length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">
            <span>登录条目总数</span>
            <Layers size={15} color="#38bdf8" />
          </div>
          <div className="stat-value">{snapshot.totalLoginItems}</div>
          <div className="stat-sub">
            另有 {snapshot.nonLoginCount} 条非登录项（笔记/卡片等）原样保留
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            <span>可一键无损合并重复</span>
            <CopyCheck size={15} color="#10b981" />
          </div>
          <div
            className="stat-value"
            style={{
              color:
                snapshot.autoMergeableRedundantCount > 0
                  ? "#34d399"
                  : "var(--text-primary)",
            }}
          >
            {snapshot.autoMergeableRedundantCount}
          </div>
          <div className="stat-sub">
            共 {snapshot.exactDuplicateGroups.length} 组完全重复 · 已合并{" "}
            {snapshot.resolvedMergesCount} 条
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            <span>待人工确认冲突组</span>
            <AlertTriangle size={15} color="#f59e0b" />
          </div>
          <div
            className="stat-value"
            style={{
              color:
                snapshot.conflictGroups.length > 0
                  ? "#fbbf24"
                  : "var(--text-primary)",
            }}
          >
            {snapshot.conflictGroups.length}
          </div>
          <div className="stat-sub">
            同站同号不同密码/2FA，绝不自动覆盖
          </div>
        </div>

        <div
          className="stat-card"
          style={{ cursor: "pointer" }}
          onClick={() => onNavigate("audit")}
          title="点击进入 Watchtower 安全瞭望台"
        >
          <div className="stat-label">
            <span>Watchtower 安全评分</span>
            <ShieldAlert
              size={15}
              color={
                snapshot.audit.securityScore >= 85
                  ? "#10b981"
                  : snapshot.audit.securityScore >= 65
                  ? "#f59e0b"
                  : "#f43f5e"
              }
            />
          </div>
          <div
            className="stat-value"
            style={{
              color:
                snapshot.totalLoginItems === 0
                  ? "var(--text-primary)"
                  : snapshot.audit.securityScore >= 85
                  ? "#34d399"
                  : snapshot.audit.securityScore >= 65
                  ? "#fbbf24"
                  : "#fb7185",
            }}
          >
            {snapshot.totalLoginItems === 0 ? "—" : `${snapshot.audit.securityScore}/100`}
          </div>
          <div className="stat-sub">
            复用 {snapshot.audit.reusedItemCount} · 弱密 {snapshot.audit.weakItems.length}
            {snapshot.audit.breachCheckedAt
              ? ` · 泄露 ${snapshot.audit.breachedItems.length}`
              : ""}
            {snapshot.audit.unsecuredItems.length > 0
              ? ` · HTTP ${snapshot.audit.unsecuredItems.length}`
              : ""}
          </div>
        </div>
      </div>

      {!hasData ? (
        <div className="card empty-state">
          <FileUp size={36} color="#38bdf8" />
          <div style={{ fontSize: 16, fontWeight: 600, color: "var(--text-primary)" }}>
            尚未导入任何密码库文件
          </div>
          <div style={{ maxWidth: 520, fontSize: 13.5, lineHeight: 1.6 }}>
            支持同时导入 1 份主库（Bitwarden 未加密 JSON）与多份外部导出（Apple 密码 CSV、1Password CSV / .1pux）。
            所有文件均由 Rust 后端直接读取解析，明文绝不进入前端 WebView。
          </div>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", justifyContent: "center" }}>
            <button
              className="btn btn-primary"
              onClick={() => onNavigate("import")}
            >
              <FileUp size={15} />
              导入本地导出文件
            </button>
            <button
              className="btn"
              onClick={() => onNavigate("sync")}
            >
              <Cloud size={15} />
              直连 Bitwarden / Vaultwarden
            </button>
          </div>
        </div>
      ) : (
        <div className="overview-split">
          {/* Action Center */}
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ fontSize: 15, fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
              <Sparkles size={16} color="#38bdf8" />
              推荐处理流程
            </div>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 14,
                padding: "12px 14px",
                borderRadius: 10,
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 13.5, fontWeight: 600 }}>
                  1. 一键合并完全重复项
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 3, lineHeight: 1.5 }}>
                  {snapshot.autoMergeableRedundantCount > 0
                    ? `发现 ${snapshot.exactDuplicateGroups.length} 组共 ${snapshot.autoMergeableRedundantCount} 条冗余副本，自动保留 Passkey/TOTP/全部 URL 与备注`
                    : "当前无完全重复项，无需清理"}
                </div>
              </div>
              {snapshot.autoMergeableRedundantCount > 0 ? (
                <button
                  className="btn btn-emerald btn-sm"
                  onClick={onAutoMergeAll}
                  disabled={busy}
                >
                  一键无损合并
                </button>
              ) : (
                <CheckCircle2 size={18} color="#10b981" style={{ flexShrink: 0 }} />
              )}
            </div>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 14,
                padding: "12px 14px",
                borderRadius: 10,
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 13.5, fontWeight: 600 }}>
                  2. 人工并排裁决冲突组
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 3, lineHeight: 1.5 }}>
                  {snapshot.conflictGroups.length > 0
                    ? `有 ${snapshot.conflictGroups.length} 组同站条目存在密码/2FA 或登录名差异，等待你逐字段组合确认`
                    : "全部冲突组已处理完毕"}
                </div>
              </div>
              {snapshot.conflictGroups.length > 0 ? (
                <button
                  className="btn btn-sm"
                  onClick={() => onNavigate("conflicts")}
                >
                  去处理 <ArrowRight size={13} />
                </button>
              ) : (
                <CheckCircle2 size={18} color="#10b981" style={{ flexShrink: 0 }} />
              )}
            </div>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 14,
                padding: "12px 14px",
                borderRadius: 10,
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 13.5, fontWeight: 600 }}>
                  3. 检查安全审计 & 导出清洗后密码库
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 3, lineHeight: 1.5 }}>
                  已归组 {snapshot.siteClusters.length} 个站点（其中 {multiAccountSites} 个含多账号），支持无损导出标准 Bitwarden JSON（0600 权限）
                </div>
              </div>
              <button
                className="btn btn-primary btn-sm"
                onClick={onExport}
                disabled={busy}
              >
                <Download size={13} />
                导出 JSON
              </button>
            </div>
          </div>

          {/* Sources + Security isolation card */}
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ fontSize: 14, fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
                <FolderArchive size={15} color="#38bdf8" />
                已加载数据源（{snapshot.sources.length}）
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {snapshot.sources.map((src) => (
                  <div
                    key={src.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      fontSize: 12.5,
                      padding: "8px 10px",
                      borderRadius: 8,
                      background: "var(--bg-canvas)",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                      {src.isPrimary && <span className="pill pill-primary">主库</span>}
                      <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {src.fileName}
                      </span>
                    </div>
                    <span style={{ color: "var(--text-muted)", flexShrink: 0 }}>
                      {src.loginCount} 登录 / {src.nonLoginCount} 其他
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontSize: 13.5, fontWeight: 600, display: "flex", alignItems: "center", gap: 7, color: "#6ee7b7" }}>
                <Lock size={14} />
                安全隔离运行中
              </div>
              <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.65 }}>
                • 文件路径直通 Rust 读写，明文不经 WebView 内存<br />
                • 敏感字段托管于 <span className="mono">ZeroizeOnDrop</span> 内存，关闭或点击「清空内存」即擦除<br />
                • 复制密码由 Rust 写入剪贴板，30 秒后校验一致自动清空
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
