import { VersionCompare } from "./VersionCompare";
import { useEffect, useRef, useState } from "react";
import { FileLock2, LockKeyhole, ShieldCheck } from "lucide-react";
import { lockNow, sessionActivity, pickLocalVault, openLocalVault, saveLocalVault, type LockStatus } from "../api";
import type { VaultSnapshotDto } from "../types";

interface Props {
  status: LockStatus;
  onLocked: () => void;
  onMinutes: (minutes: number) => void;
  canSave: boolean;
  canOpen: boolean;
  busy: boolean;
  onOpen: (snapshot: VaultSnapshotDto) => void;
  notify: (msg: string, kind: "success" | "error") => void;
}

export function LocalVault({ status, onLocked, onMinutes, canSave, canOpen, busy, onOpen, notify }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [history, setHistory] = useState(false);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const active = useRef(false);

  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  function close() {
    setPassword("");
    setConfirm("");
    setError("");
    setHistory(false);
    setOpen(false);
    dialog.current?.close();
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (pending || !password || (!canSave && !canOpen)) return;
    if (canSave && (Array.from(password.trim()).length < 12 || password !== confirm)) {
      setError("请使用至少 12 个字符的口令，并确保两次输入一致。");
      return;
    }
    setPending(true);
    setError("");
    try {
      const path = await pickLocalVault(canSave);
      if (!path || !active.current) return;
      if (canSave) {
        await saveLocalVault(path, password);
        notify("已保存加密备份。后续修改需重新保存。", "success");
      } else {
        const next = await openLocalVault(path, password);
        if (!active.current) return;
        onOpen(next);
        notify(`已恢复 ${next.totalLoginItems} 条登录和 ${next.nonLoginCount} 条其他记录`, "success");
      }
      close();
    } catch (err) {
      setError(String(err));
    } finally {
      setPending(false);
    }
  }

  async function lock() {
    try { await lockNow(); onLocked(); }
    catch { notify("锁定请求失败，请检查系统认证状态", "error"); }
  }

  return <>
    <div className="local-controls">
      <button className="btn btn-sm" disabled={busy} onClick={() => { setOpen(true); dialog.current?.showModal(); }}>
        <FileLock2 size={14} />加密备份
      </button>
      {status.available && <button className="btn btn-sm" onClick={lock} title="立即锁定，未保存的表单将关闭">
        <LockKeyhole size={14} />锁定
      </button>}
    </div>
    <dialog ref={dialog} className={history ? "organize local-vault version-dialog" : "organize local-vault"} aria-labelledby="vault-security-title"
      onCancel={e => { e.preventDefault(); if (!pending) close(); }}>
      {open && history && <VersionCompare pending={pending} setPending={setPending}
        close={close} restored={next => {
          if (!active.current) return;
          close();
          onOpen(next);
          notify("已恢复所选字段，可撤销。未写入云端。", "success");
        }} />}
      {open && !history && <>
        <h2 id="vault-security-title"><ShieldCheck size={19} /> 本地安全</h2>
        {status.available ? <>
          <label className="lock-period">无操作后自动锁定
            <select className="input input-sm" value={status.minutes} disabled={pending}
              onChange={async e => {
                const minutes = Number(e.target.value);
                try { await sessionActivity(minutes); onMinutes(minutes); }
                catch { setError("自动锁定时间设置失败"); }
              }}>
              {[1, 5, 15, 30].map(n => <option key={n} value={n}>{n} 分钟</option>)}
            </select>
          </label>
          <span>锁定后通过 Touch ID 或 Mac 登录密码解锁。已保存的本地修改保留，未提交的表单会关闭。</span>
        </> : <span>{/* Session lock is backed only by macOS owner authentication for now. */}
          {navigator.userAgent.includes("Windows")
            ? "Windows 版暂不支持自动锁定。离开电脑前请使用「清空内存并重置」或关闭应用。"
            : "当前设备无法使用 macOS 系统认证，未启用自动锁定。"}</span>}
        {canSave && <button className="btn" disabled={pending} onClick={() => {
          setPassword("");
          setConfirm("");
          setError("");
          setHistory(true);
        }}>对比历史版本</button>}
        <form onSubmit={submit}>
          <strong>{canSave ? "保存加密备份" : "打开加密备份"}</strong>
          {canSave ? <span>将当前密码库保存为 .vmvault 文件，需用独立口令打开。口令遗失无法找回。只保存本次快照，不包含云端连接、撤销记录和智能分组。</span>
            : <span>{canOpen ? "使用创建备份时的口令，在空工作区恢复为一个本地来源。不会连接服务器。" : "请在断开服务器连接的空工作区打开备份。"}</span>}
          {(canSave || canOpen) && <>
            <input className="input" type="password" aria-label="备份口令" placeholder={canSave ? "独立备份口令，至少 12 个字符" : "备份口令"}
              autoComplete="off" required disabled={pending} value={password} onChange={e => setPassword(e.target.value)} />
            {canSave && <input className="input" type="password" autoComplete="off" aria-label="确认备份口令"
              placeholder="再次输入备份口令" required disabled={pending} value={confirm} onChange={e => setConfirm(e.target.value)} />}
          </>}
          {error && <div role="alert">{error}</div>}
          <div className="organize-actions">
            <button type="button" className="btn" disabled={pending} onClick={close}>关闭</button>
            <button className="btn btn-primary" disabled={pending || !password || (!canSave && !canOpen)}>
              {pending ? "处理中…" : canSave ? "选择保存位置" : "选择备份文件"}
            </button>
          </div>
        </form>
      </>}
    </dialog>
  </>;
}
