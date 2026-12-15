import { useEffect, useState } from "react";
import { Copy, Eye, EyeOff, KeyRound, ShieldCheck } from "lucide-react";
import { copyItemSecret, revealItemSecret } from "../api";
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

  // Auto-hide revealed secret from WebView memory after 20 seconds
  useEffect(() => {
    if (!revealed) return;
    const timer = window.setTimeout(() => {
      setRevealed(null);
    }, 20000);
    return () => window.clearTimeout(timer);
  }, [revealed]);

  // Reset if item changes
  useEffect(() => {
    setRevealed(null);
  }, [item.id]);

  async function handleToggleReveal() {
    if (revealed) {
      setRevealed(null);
      return;
    }
    setLoading(true);
    try {
      const secret = await revealItemSecret(item.id);
      setRevealed(secret);
    } catch (e) {
      onNotify(`读取条目失败: ${String(e)}`, "error");
    } finally {
      setLoading(false);
    }
  }

  async function handleCopy(field: "password" | "totp") {
    try {
      const secs = await copyItemSecret(item.id, field);
      onNotify(
        `已由 Rust 后端直接复制${field === "password" ? "密码" : " TOTP"}至剪贴板，${secs} 秒后将自动校验清空`,
        "success"
      );
    } catch (e) {
      onNotify(`复制失败: ${String(e)}`, "error");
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
            color: revealed ? "#7dd3fc" : "var(--text-primary)",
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
          {(item.hasPassword || item.hasNotes || item.hasTotp) && (
            <button
              className="btn btn-icon"
              onClick={handleToggleReveal}
              disabled={loading}
              title={revealed ? "立即隐藏（20秒自动隐藏）" : "按需临时查看明文"}
            >
              {revealed ? <EyeOff size={13} /> : <Eye size={13} />}
            </button>
          )}
          {item.hasPassword && (
            <button
              className="btn btn-icon"
              onClick={() => handleCopy("password")}
              title="Rust 侧直接复制密码（30秒后校验清空）"
            >
              <Copy size={13} />
            </button>
          )}
          {item.hasTotp && (
            <button
              className="btn btn-icon"
              onClick={() => handleCopy("totp")}
              title="Rust 侧直接复制 TOTP 密钥（30秒后校验清空）"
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

      {revealed && revealed.totp && (
        <div
          className="secret-box mono"
          style={{ fontSize: 11.5, color: "#6ee7b7" }}
        >
          <div className="field-label" style={{ marginBottom: 3 }}>
            TOTP 配置
          </div>
          {revealed.totp}
        </div>
      )}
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
