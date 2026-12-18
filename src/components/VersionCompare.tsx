import { useState } from "react";
import { History } from "lucide-react";
import { compareSnapshot, pickLocalVault, restoreSnapshotField, type Comparison, type VersionField, type VersionRow } from "../api";
import type { VaultSnapshotDto } from "../types";

const labels = { password: "密码", totp: "TOTP", username: "用户名", notes: "备注", folder: "文件夹", favorite: "收藏状态" };
const kinds = { changed: "有变化", backupOnly: "仅备份", currentOnly: "仅当前", ambiguous: "无法匹配" };

export function VersionCompare({ pending, setPending, close, restored }: {
  pending: boolean;
  setPending: (state: boolean) => void;
  close: () => void;
  restored: (snapshot: VaultSnapshotDto) => void;
}) {
  const [path, setPath] = useState("");
  const [report, setReport] = useState<Comparison>();
  const [selection, select] = useState<{ row: VersionRow; field: VersionField }>();
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(50);
  const rows = report?.rows.filter(row =>
    [row.name, row.username, row.site, kinds[row.kind], ...row.changes].join(" ").toLowerCase().includes(query.trim().toLowerCase())
  ) ?? [];

  async function choose() {
    setPending(true);
    setError("");
    try {
      const file = await pickLocalVault(false);
      if (file) {
        setPath(file);
        setReport(undefined);
        setQuery("");
        setLimit(50);
      }
    } catch (err) { setError(String(err)); }
    finally { setPending(false); }
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || !path) return;
    const password = String(new FormData(event.currentTarget).get("password") ?? "");
    event.currentTarget.reset();
    setPending(true);
    setError("");
    try {
      if (selection && report && selection.row.itemId) {
        const { row: { itemId, revision }, field } = selection;
        restored(await restoreSnapshotField(path, password, { digest: report.digest, itemId: itemId!, revision, field }));
      } else {
        setReport(await compareSnapshot(path, password));
      }
    } catch (err) { setError(String(err)); }
    finally { setPending(false); }
  }

  return <>
    <h2 id="vault-security-title"><History size={19} />{selection ? "确认恢复单个字段" : "对比历史版本"}</h2>
    {!selection && <>
      <span>备份 → 当前 · 只对比登录项。按唯一标识匹配，标识改变时可能分别列为仅备份和仅当前。</span>
      <button className="btn" disabled={pending} onClick={choose}>{path ? "更换备份文件" : "选择 .vmvault 备份"}</button>
    </>}
    {path && <span className="mono" title={path}>{path.split(/[\\/]/).pop()}</span>}
    {selection && <>
      <strong>{selection.row.name} · {selection.row.username} · {selection.row.site}</strong>
      {selection.row.warning && <div role="alert">{selection.row.warning}</div>}
      <span>将用备份中的「{labels[selection.field]}」覆盖当前值。只修改本地记录，可撤销。不会直接写回云端或更改网站密码。</span>
    </>}
    {report && !selection && <>
      <span>{Object.entries(kinds).map(([key, label]) => label + " " + report.rows.filter(r => r.kind === key).length).join(" · ")} · 未发现变化 {report.unchanged}</span>
      <input className="input" type="search" placeholder="搜索名称、账号、站点或变化" aria-label="搜索版本差异"
        value={query} onChange={e => { setQuery(e.target.value); setLimit(50); }} />
      <div className="organize-list" key={query}>
        {rows.slice(0, limit).map((row, i) => <div key={i}>
          <strong>{row.name}</strong> · {row.username} · {row.site}
          <div>{[kinds[row.kind], ...row.changes].join(" · ")}</div>
          {row.warning && <div className="version-warning">{row.warning}</div>}
          {row.itemId && row.fields.length > 0 && <div className="version-actions">
            {row.fields.map(field => <button key={field} className="btn btn-sm" onClick={() => select({ row, field })}>恢复{labels[field]}</button>)}
          </div>}
        </div>)}
        {!rows.length && <div>{report.rows.length ? "没有匹配的差异" : "登录项未发现差异"}</div>}
        {rows.length > limit && <button className="btn" onClick={() => setLimit(limit + 50)}>再显示 50 条</button>}
      </div>
    </>}
    {error && <div role="alert">{error}</div>}
    {path && (!report || selection) ? <form onSubmit={submit} key={path}>
      <input className="input" required name="password" type="password" autoComplete="off" aria-label="历史备份口令"
        placeholder={selection ? "再次输入备份口令以确认" : "输入该文件的备份口令"} disabled={pending} />
      <div className="organize-actions">
        <button type="button" className="btn" disabled={pending} onClick={() => {
          if (!selection) return close();
          setError("");
          select(undefined);
        }}>{selection ? "返回差异" : "关闭"}</button>
        <button className="btn btn-primary" disabled={pending}>{pending ? "处理中…" : selection ? "确认本地恢复" : "查看差异"}</button>
      </div>
    </form> : <div className="organize-actions"><button className="btn" disabled={pending} onClick={close}>关闭</button></div>}
  </>;
}
