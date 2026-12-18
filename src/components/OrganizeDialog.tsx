import { useEffect, useMemo, useRef, useState } from "react";
import type { BatchOrganizeEdit, MaskedItemDto } from "../types";
import { organizePreview } from "../vaultBrowser";

interface Props {
  selected: MaskedItemDto[];
  items: MaskedItemDto[];
  onCancel: () => void;
  onApply: (edits: BatchOrganizeEdit[]) => Promise<void>;
}

export function OrganizeDialog({ selected, items, onCancel, onApply }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const [mode, setMode] = useState("keep");
  const [folder, setFolder] = useState("");
  const [favorite, setFavorite] = useState("keep");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [limit, setLimit] = useState(50);
  const choices = useMemo(() => Array.from(new Set(items.flatMap(item =>
    item.folderName ? [item.folderName] : []))).sort(), [items]);
  const valid = mode !== "move" || !!folder.trim();
  const preview = useMemo(() => organizePreview(selected,
    mode === "keep" || !valid ? undefined : mode === "move" ? folder : "",
    favorite === "keep" ? undefined : favorite === "add"),
    [selected, mode, folder, favorite, valid]);

  useEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);

  async function apply() {
    if (pending || !valid || !preview.length) return;
    setPending(true);
    try {
      await onApply(preview.map(row => row.edit));
    } catch (err) {
      setError(String(err));
      setPending(false);
    }
  }

  return <dialog ref={ref} className="organize" aria-labelledby="organize-title"
    onCancel={e => { e.preventDefault(); if (!pending) onCancel(); }}>
    <h2 id="organize-title">批量整理 · 已选 {selected.length} 条</h2>
    <div className="organize-controls">
      <label>文件夹
        <select className="input" value={mode} disabled={pending} onChange={e => setMode(e.target.value)}>
          <option value="keep">保持不变</option>
          <option value="move">移入文件夹</option>
          <option value="clear">移出文件夹</option>
        </select>
      </label>
      <label>收藏
        <select className="input" value={favorite} disabled={pending} onChange={e => setFavorite(e.target.value)}>
          <option value="keep">保持不变</option>
          <option value="add">加入收藏</option>
          <option value="remove">取消收藏</option>
        </select>
      </label>
    </div>
    {mode === "move" && <>
      <input list="organize-folders" className="input" aria-label="目标文件夹" placeholder="选择已有文件夹或输入新名称"
        disabled={pending} value={folder} onChange={e => setFolder(e.target.value)} />
      <datalist id="organize-folders">{choices.map(name => <option key={name} value={name} />)}</datalist>
    </>}
    <div aria-live="polite">{valid
      ? `变更预览 · 修改 ${preview.length} 条，跳过 ${selected.length - preview.length} 条未变化记录`
      : "请输入目标文件夹名称"}</div>
    {valid && preview.length > 0 && <div className="organize-list" key={mode + favorite + folder}>
      {preview.slice(0, limit).map(({ edit, label }) => <div key={edit.id}>
        <strong>{label}</strong>
        {(edit.oldFolder ?? "") !== edit.folder && <div>文件夹　{edit.oldFolder || "未归类"} → {edit.folder || "未归类"}</div>}
        {edit.oldFavorite !== edit.favorite && <div>收藏　{edit.favorite ? "未收藏 → 已收藏" : "已收藏 → 未收藏"}</div>}
      </div>)}
      {limit < preview.length && <button className="btn btn-xs" onClick={() => setLimit(limit + 50)}>查看更多</button>}
    </div>}
    <div>本地修改可一次撤销。个人条目需另行确认回写，组织条目不会回写。</div>
    {error && <div role="alert">{error}</div>}
    <div className="organize-actions">
      <button className="btn" disabled={pending} onClick={onCancel}>取消</button>
      <button className="btn btn-primary" disabled={!valid || !preview.length || pending} onClick={apply}>
        {pending ? "正在应用…" : `确认修改 ${valid ? preview.length : 0} 条`}
      </button>
    </div>
  </dialog>;
}
