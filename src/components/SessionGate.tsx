import { useCallback, useEffect, useRef, useState } from "react";
import { LockKeyhole } from "lucide-react";
import { lockStatus, sessionActivity, unlockSession, type LockStatus } from "../api";

export interface SessionControls {
  status: LockStatus;
  onLocked: () => void;
  onMinutes: (n: number) => void;
}

export function SessionGate({ children }: { children: (controls: SessionControls) => React.ReactNode }) {
  const [status, setStatus] = useState<LockStatus>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const version = useRef(0);
  const refresh = useCallback(async () => {
    const request = ++version.current;
    try {
      const next = await lockStatus();
      if (request === version.current) {
        setStatus(old => old && old.locked === next.locked && old.available === next.available &&
          old.minutes === next.minutes ? old : next);
        setError("");
      }
    } catch {
      if (request === version.current) {
        setStatus(undefined);
        setError("无法确认锁定状态，请重试");
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
    if (!status?.available || status.locked) return;
    let last = -Infinity;
    const activity = (event: Event) => {
      if (!event.isTrusted || document.hidden || performance.now() - last < 1500) return;
      last = performance.now();
      void sessionActivity().catch(refresh);
    };
    const events = ["pointerdown", "pointermove", "keydown", "wheel"];
    events.forEach(name => window.addEventListener(name, activity, true));
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    const timer = window.setInterval(refresh, 1000);
    return () => {
      events.forEach(name => window.removeEventListener(name, activity, true));
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
      window.clearInterval(timer);
    };
  }, [refresh, status?.available, status?.locked]);

  async function unlock() {
    setPending(true);
    setError("");
    try {
      await unlockSession();
      await refresh();
    } catch {
      setError("未完成系统认证，密码库仍已锁定");
    } finally {
      setPending(false);
    }
  }

  if (!status || status.locked) return <main className="session-gate">
    <LockKeyhole size={34} />
    <h1>{status ? "密码库已锁定" : "VaultMerge"}</h1>
    {status && <p>请使用 Touch ID 或 Mac 登录密码继续</p>}
    {error && <span role="alert">{error}</span>}
    {status ? <button className="btn btn-primary" disabled={pending} onClick={unlock}>
      {pending ? "等待系统认证…" : "解锁密码库"}
    </button> : error && <button className="btn" onClick={refresh}>重试</button>}
  </main>;
  return children({
    status,
    onLocked: () => { version.current++; setStatus({ ...status, locked: true }); },
    onMinutes: minutes => { version.current++; setStatus({ ...status, minutes }); },
  });
}
