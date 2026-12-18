import { useEffect, useRef, useState } from "react";
import { Copy, Eye, EyeOff, KeyRound, ShieldCheck } from "lucide-react";
import { copyItemSecret, revealItemSecret, copyTotpCode, showTotpCode, type TotpCode } from "../api";
import type { MaskedItemDto, RevealedSecretDto } from "../types";

interface SecretCellProps {
  item: MaskedItemDto;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  showNotesWhenRevealed?: boolean;
}

export function SecretCell({
  item,
  onNotify,
  showNotesWhenRevealed = true,
}: SecretCellProps) {
  const [revealed, setRevealed] = useState<RevealedSecretDto | null>(null);
  const [loading, setLoading] = useState(false);

  const [code, setCode] = useState<TotpCode | null>(null);
  const [remaining, setRemaining] = useState(0);
  const generation = useRef(0);

  function hide() {
    generation.current++;
    setRevealed(null);
    setCode(null);
    setLoading(false);
  }

  useEffect(() => {
    hide();
    return () => { generation.current++; };
  }, [item]);

  useEffect(() => {
    if (!revealed && !code && !loading) return;
    window.addEventListener("blur", hide);
    document.addEventListener("visibilitychange", hide);
    const timeout = window.setTimeout(hide, 20000);
    return () => {
      window.clearTimeout(timeout);
      window.removeEventListener("blur", hide);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [revealed, code, loading]);

  useEffect(() => {
    if (!code) return;
    const timer = window.setInterval(() => {
      const seconds = code.expiresAt - Math.floor(Date.now() / 1000);
      if (seconds <= 0) hide();
      else setRemaining(seconds);
    }, 250);
    return () => window.clearInterval(timer);
  }, [code]);

  async function toggle(kind: "password" | "code") {
    hide();
    if (kind === "password" ? revealed : code) return;
    const request = generation.current;
    setLoading(true);
    try {
      if (kind === "code") {
        const next = await showTotpCode(item.id);
        if (generation.current !== request) return;
        const seconds = next.expiresAt - Math.floor(Date.now() / 1000);
        if (seconds <= 0) return onNotify("验证码已过期，请重新查看", "info");
        setRemaining(seconds);
        setCode(next);
      } else {
        const secret = await revealItemSecret(item.id);
        if (generation.current === request) setRevealed(secret);
      }
    } catch (e) {
      if (generation.current === request) onNotify(`读取失败：${String(e)}`, "error");
    } finally {
      if (generation.current === request) setLoading(false);
    }
  }

  async function handleCopy(otp?: TotpCode) {
    try {
      const seconds = otp ? await copyTotpCode(item.id, otp.expiresAt) : await copyItemSecret(item.id, "password");
      onNotify(`已复制${otp ? "动态验证码" : "密码"}，${seconds} 秒后校验清空剪贴板`, "success");
    } catch (e) {
      onNotify(`复制失败：${String(e)}`, "error");
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
      <div
        className="secret-box"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
        }}
      >
        <span
          className={`mono ${revealed ? "" : "truncate"}`}
          style={{
            color: revealed ? "var(--accent)" : "var(--text-primary)",
            fontSize: 12.5,
            minWidth: 0,
            wordBreak: revealed ? "break-all" : undefined,
          }}
          title={revealed ? undefined : item.maskedPassword}
        >
          {revealed
            ? revealed.password || "（无密码 / 纯 Passkey）"
            : item.maskedPassword}
        </span>

        <div style={{ display: "flex", gap: 4, flexShrink: 0 }}>
          {(item.hasPassword || (showNotesWhenRevealed && item.hasNotes)) && (
            <button
              className="btn btn-icon"
              onClick={() => toggle("password")}
              disabled={loading}
              title={revealed ? "立即隐藏（20秒自动隐藏）" : "按需临时查看明文"}
            >
              {revealed ? <EyeOff size={13} /> : <Eye size={13} />}
            </button>
          )}
          {item.hasPassword && (
            <button
              className="btn btn-icon"
              onClick={() => handleCopy()}
              title="Rust 侧直接复制密码（30秒后校验清空）"
            >
              <Copy size={13} />
            </button>
          )}
          {item.hasTotp && (
            <button
              className="btn btn-icon"
              onClick={() => toggle("code")} disabled={loading}
              aria-expanded={!!code} title={code ? "隐藏验证码" : "查看动态验证码"}
            >
              <ShieldCheck size={13} />
            </button>
          )}
        </div>
      </div>

      {revealed && showNotesWhenRevealed && revealed.notes && (
        <div
          className="secret-box"
          style={{
            fontSize: 12,
            color: "var(--text-secondary)",
            whiteSpace: "pre-wrap",
          }}
        >
          <div className="field-label" style={{ marginBottom: 4 }}>
            备注明文（20秒后自动隐藏）
          </div>
          {revealed.notes}
        </div>
      )}

      {code && <div className="totp-code">
        <strong className="mono">{code.value}</strong>
        <span>{remaining} 秒</span>
        <button className="btn btn-icon" title="复制动态验证码" disabled={remaining < 2}
          onClick={() => handleCopy(code)}><Copy size={13} /></button>
      </div>}
    </div>
  );
}

export function StrengthBadge({ score }: { score: number | null }) {
  if (score === null) {
    return (
      <span className="pill pill-emerald">
        <KeyRound size={11} />
        无密码/Passkey
      </span>
    );
  }
  if (score <= 1) {
    return <span className="pill pill-rose">极弱 ({score}/4)</span>;
  }
  if (score === 2) {
    return <span className="pill pill-amber">偏弱 ({score}/4)</span>;
  }
  if (score === 3) {
    return <span className="pill pill-primary">良好 ({score}/4)</span>;
  }
  return <span className="pill pill-emerald">强 ({score}/4)</span>;
}
