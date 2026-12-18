import { useMemo } from "react";
import {
  AlertTriangle, ArrowRight, CheckCircle2, Cloud, CopyCheck, Download, FileUp, Clock3, ChevronRight,
  FolderArchive, Globe, Layers, Lock, ShieldCheck,
} from "lucide-react";
import type { ActiveTab, VaultSnapshotDto, MaskedItemDto } from "../types";
import { overviewChanges } from "../recentItems";
import { VaultDial } from "./VaultDial";
import "./OverviewView.css";

const localTime = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
});

interface OverviewViewProps {
  snapshot: VaultSnapshotDto;
  onNavigate: (tab: ActiveTab) => void;
  onAutoMergeAll: () => void;
  onExport: () => void;
  onEdit: (item: MaskedItemDto) => void;
  busy: boolean;
}

export function OverviewView({ snapshot, onNavigate, onAutoMergeAll, onExport, onEdit, busy }: OverviewViewProps) {
  const { totalLoginItems, nonLoginCount, audit, siteClusters, autoMergeableRedundantCount,
    conflictGroups, exactDuplicateGroups, resolvedMergesCount, sources } = snapshot;
  const hasData = totalLoginItems + nonLoginCount > 0;
  const multi = siteClusters.filter(c => c.accountCount >= 2).length;
  const latest = useMemo(() => overviewChanges(siteClusters), [siteClusters]);
  const stats = [
    { icon: Layers, label: "登录条目", value: totalLoginItems, detail: `其他类型 ${nonLoginCount} 条`, tab: "vault" },
    { icon: CopyCheck, label: "可合并副本", value: autoMergeableRedundantCount, detail: `${exactDuplicateGroups.length} 组重复 · 已合并 ${resolvedMergesCount} 条`, tab: "conflicts" },
    { icon: AlertTriangle, label: "待确认冲突", value: conflictGroups.length, detail: "核对登录名与凭据", tab: "conflicts" },
    { icon: ShieldCheck, label: "安全评分", value: totalLoginItems ? audit.securityScore : "—",
      detail: [`复用 ${audit.reusedItemCount}`, `弱密 ${audit.weakItems.length}`,
        audit.breachCheckedAt && `泄露 ${audit.breachedItems.length}`, audit.unsecuredItems.length > 0 && `HTTP ${audit.unsecuredItems.length}`].filter(Boolean).join(" · "), tab: "audit" },
  ] as const;

  return <div className="overview">
    {!hasData && <section className="welcome">
      <div className="vault-cover">
        <div>
          <span className="cover-mark"><Lock size={14}/> VaultMerge</span>
          <h1>开始管理你的密码库</h1>
          <p>在本地整理账号、检查重复项，按时间查看最近的修改。</p>
        </div>
        <VaultDial />
      </div>
      <div className="entry-options">
        <button onClick={() => onNavigate("import")} disabled={busy}>
          <FileUp/><span><strong>导入本地文件</strong>支持 Bitwarden 未加密 JSON、Apple 密码 CSV 和 1Password 导出</span><ArrowRight/>
        </button>
        <button onClick={() => onNavigate("sync")} disabled={busy}>
          <Cloud/><span><strong>连接云端密码库</strong>登录 Bitwarden 或自托管的 Vaultwarden 服务器</span><ArrowRight/>
        </button>
      </div>
    </section>}
    <section>
      <div className="section-head">
        <h2>密码库概况</h2>
        {hasData && <span>{siteClusters.length} 个站点 · {multi} 个多账号站点</span>}
      </div>
      <div className="stats-grid">
        {stats.map(({icon: Icon, label, value, detail, tab}) =>
          <button className="stat-card" key={label} onClick={() => onNavigate(tab)}>
            <span className="stat-label"><Icon size={17}/>{label}</span>
            <span className="stat-value">{value}{tab === "audit" && totalLoginItems > 0 && <small> / 100</small>}</span>
            <span className="stat-sub">{detail}</span>
          </button>)}
      </div>
    </section>
    {hasData && <section className="recent-log">
      <div className="section-head">
        <h2><Clock3 size={16}/>最近修改</h2>
        <button onClick={() => onNavigate("vault")}>查看全部 <ArrowRight size={14}/></button>
      </div>
      {latest.map(({item, revision}) => <button className="recent-row" key={item.id} onClick={() => onEdit(item)} disabled={busy}>
        <span className="site-monogram" aria-hidden="true">{Array.from(item.name || item.siteDisplay || "·")[0].toUpperCase()}</span>
        <strong className="truncate">{item.name || item.siteDisplay}</strong>
        <span className="truncate">{item.username || "无用户名"}</span>
        <time dateTime={item.revisionDate ?? undefined}>{localTime.format(revision.timestamp)}</time>
        <ChevronRight size={14}/>
      </button>)}
      {!latest.length && <p>暂无带修改时间的登录条目</p>}
    </section>}
    {hasData && <div className="overview-split">
      <section>
        <h2>整理与导出</h2>
        <div className="card task-list">
          <div>
            <CopyCheck />
            <div><strong>合并完全重复项</strong><p>{autoMergeableRedundantCount ?
              "合并时保留通行密钥、TOTP、网址与备注" : "暂无需要合并的副本"}</p></div>
            {autoMergeableRedundantCount ? <button className="btn btn-primary btn-sm" onClick={onAutoMergeAll} disabled={busy}>一键无损合并</button> : <CheckCircle2/>}
          </div>
          <div>
            <AlertTriangle />
            <div><strong>核对冲突记录</strong><p>{conflictGroups.length ?
              `${conflictGroups.length} 组存在差异，可逐字段选择` : "全部冲突组已处理"}</p></div>
            {conflictGroups.length ? <button className="btn btn-sm" onClick={() => onNavigate("conflicts")}>去处理 <ArrowRight size={14}/></button> : <CheckCircle2/>}
          </div>
          <div>
            <Globe />
            <div><strong>导出 Bitwarden JSON</strong><p>文件含明文密码，请妥善保管</p></div>
            <button className="btn btn-sm" onClick={onExport} disabled={busy}><Download size={14}/>导出 JSON</button>
          </div>
        </div>
      </section>
      <section>
        <h2>已加载数据源 · {sources.length}</h2>
        <div className="card task-list">
          {sources.map(src => <div key={src.id}>
            <FolderArchive />
            <div><strong className="truncate" title={src.fileName}>{src.fileName}</strong><p>{src.loginCount} 登录 · {src.nonLoginCount} 其他</p></div>
            {src.isPrimary && <span className="pill pill-primary">主库</span>}
          </div>)}
          <div><Lock/><div><strong>本地保护</strong><p>文件由 Rust 直接解析。复制密码 30 秒后，若剪贴板内容未变，应用会将其清空。</p></div></div>
        </div>
      </section>
    </div>}
  </div>;
}
