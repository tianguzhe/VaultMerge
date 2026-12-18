import { useRef, useState } from "react";
import type { PullActivity } from "../types";
import { formatRevision } from "../recentItems";

const kinds = {
  added: "新增", updated: "更新", trashed: "移入回收站", restored: "已恢复", missing: "本次未找到",
};

export function PullReport({ report }: { report: PullActivity | null }) {
  const details = useRef<HTMLDetailsElement>(null);
  const [onlyWarnings, setOnlyWarnings] = useState(false);
  const [limit, setLimit] = useState(50);
  if (!report) return <div className="card pull-report">
    <strong>云端变化</strong>　首次拉取建立基准，同一连接再次拉取后可查看变化。
  </div>;

  const warnings = report.entries.filter(row => row.warning || row.kind === "missing" || row.kind === "trashed");
  const rows = onlyWarnings ? warnings : report.entries;
  return <div className="card pull-report">
    <div className="pull-heading">
      <strong>云端变化 · {report.entries.length} 条</strong>
      <span>{formatRevision(report.pulledAt)} 拉取</span>
      {!!warnings.length && <button className="btn btn-xs" aria-pressed={onlyWarnings}
        onClick={() => { setOnlyWarnings(!onlyWarnings); setLimit(50);
          if (details.current) details.current.open = true; }}>
        {onlyWarnings ? "查看全部" : `需核对 ${warnings.length} 条`}
      </button>}
    </div>
    <p>对比本次与上次拉取的个人登录条目，含本机写回。断开连接后清除。</p>
    {report.incomplete && <p className="pull-warning" role="alert">有条目解密失败，对比不完整。已略过无法确认的新增或缺失。</p>}
    {!!report.entries.length && <details ref={details} open={warnings.length > 0}>
      <summary>{(Object.keys(kinds) as (keyof typeof kinds)[]).map(kind => {
        const n = report.entries.filter(row => row.kind === kind).length;
        return n ? <span className="pill" key={kind}>{kinds[kind]} {n}</span> : null;
      })}</summary>
      <div className="pull-rows" key={String(onlyWarnings)}>
        {rows.slice(0, limit).map((row, i) => <div className="pull-row" key={i}>
          <span className={row.kind === "missing" || row.kind === "trashed" ? "pull-warning" : ""}>{kinds[row.kind]}</span>
          <div>
            <strong>{row.name}</strong>　{[row.username, row.site].filter(Boolean).join(" · ")}
            <div>{row.changes.join(" · ")}</div>
            {row.warning && <div className="pull-warning">{row.warning}</div>}
          </div>
        </div>)}
        {rows.length > limit && <button className="btn btn-xs" onClick={() => setLimit(limit + 50)}>加载更多</button>}
      </div>
    </details>}
  </div>;
}
