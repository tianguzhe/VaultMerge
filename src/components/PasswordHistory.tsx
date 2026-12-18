import { useEffect, useRef, useState } from "react";
import { Copy, Eye, EyeOff, History, RotateCcw } from "lucide-react";
import { copyHistoryPassword, passwordHistory, revealHistoryPassword, type HistorySummary } from "../api";
import { formatRevision } from "../recentItems";

interface Props {
  itemId: string;
  onUse: (password: string) => void;
  busy: boolean;
}

export function PasswordHistory({ itemId, onUse, busy }: Props) {
  const [open, setOpen] = useState(false);
  const [entries, setEntries] = useState<HistorySummary[]>();
  const [visible, setVisible] = useState<{ token: string; password: string }>();
  const [message, setMessage] = useState("");
  const [pending, setPending] = useState(false);
  const generation = useRef(0);
  const blurred = useRef(false);
  useEffect(() => {
    function hide() {
      blurred.current = true;
      setVisible(undefined);
    }
    window.addEventListener("blur", hide);
    return () => window.removeEventListener("blur", hide);
  }, []);

  useEffect(() => {
    if (!open) return;
    const request = ++generation.current;
    setPending(true);
    passwordHistory(itemId).then(rows => {
      if (generation.current === request) setEntries(rows);
    }).catch(() => {
      if (generation.current === request) setMessage("无法读取历史记录，请收起后重试");
    }).finally(() => {
      if (generation.current === request) setPending(false);
    });
    return () => { generation.current++; };
  }, [itemId, open]);

  useEffect(() => {
    if (!visible) return;
    const hide = () => setVisible(undefined);
    const timer = window.setTimeout(hide, 20000);
    return () => window.clearTimeout(timer);
  }, [visible]);

  async function act(token: string, action: "copy" | "view" | "use") {
    const request = ++generation.current;
    blurred.current = false;
    setVisible(undefined);
    setMessage("");
    if (action === "view" && visible?.token === token) return;
    setPending(true);
    try {
      if (action === "copy") {
        const seconds = await copyHistoryPassword(itemId, token);
        if (request === generation.current) setMessage(`已复制，${seconds} 秒后校验并清空剪贴板`);
      } else {
        const password = await revealHistoryPassword(itemId, token);
        if (request !== generation.current) return;
        if (action === "view") {
          if (!blurred.current) setVisible({ token, password });
        }
        else {
          onUse(password);
          setMessage("已填入密码框，保存后生效。此操作不会修改网站上的密码。");
        }
      }
    } catch {
      if (request === generation.current) setMessage("操作失败，请重新打开条目后重试");
    } finally {
      if (request === generation.current) setPending(false);
    }
  }

  return <div className="password-history">
    <button type="button" className="btn btn-xs" aria-expanded={open} onClick={() => {
      generation.current++;
      setVisible(undefined);
      setEntries(undefined);
      setMessage("");
      setOpen(!open);
    }}>
      <History size={13} />{open ? "收起密码历史" : "查看密码历史"}
    </button>
    {open && <div className="history-body">
      {entries?.length === 0 && <span>没有历史密码记录</span>}
      {!!entries?.length && <span>历史密码 · {entries.length} 条 · 单条显示 20 秒，切换窗口自动隐藏</span>}
      {entries?.map(({ token, lastUsedDate }) => {
        const shown = visible?.token === token;
        return <div className="history-row" key={token}>
          <span className="mono">{lastUsedDate ? formatRevision(lastUsedDate) : "时间未知"}</span>
          <code>{shown ? visible.password : "••••••••"}</code>
          <button type="button" className="btn btn-icon" title={shown ? "隐藏历史密码" : "显示历史密码"}
            disabled={pending || busy} onClick={() => act(token, "view")}>
            {shown ? <EyeOff size={14} /> : <Eye size={14} />}
          </button>
          <button type="button" className="btn btn-icon" title="复制历史密码"
            disabled={pending || busy} onClick={() => act(token, "copy")}><Copy size={14} /></button>
          <button type="button" className="btn btn-xs" disabled={pending || busy}
            onClick={() => act(token, "use")}><RotateCcw size={12} />填入</button>
        </div>;
      })}
      <span role="status">{pending ? "读取中…" : message}</span>
    </div>}
  </div>;
}
