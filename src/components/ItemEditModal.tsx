import { useEffect, useState } from "react";
import {
  Dices,
  Eye,
  EyeOff,
  Pencil,
  Save,
  Trash2,
  X,
} from "lucide-react";
import { revealItemSecret } from "../api";
import type { MaskedItemDto, UpdateItemPatch } from "../types";

interface ItemEditModalProps {
  item: MaskedItemDto | null;
  onClose: () => void;
  onSave: (itemId: string, patch: UpdateItemPatch) => Promise<void>;
  onDelete: (item: MaskedItemDto) => Promise<void>;
  busy: boolean;
}

function generateStrongPassword(length = 20): string {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%^&*-_=+";
  const all = upper + lower + digits + symbols;

  const bytes = new Uint32Array(length);
  crypto.getRandomValues(bytes);

  const chars: string[] = [
    upper[bytes[0] % upper.length],
    lower[bytes[1] % lower.length],
    digits[bytes[2] % digits.length],
    symbols[bytes[3] % symbols.length],
  ];
  for (let i = 4; i < length; i++) {
    chars.push(all[bytes[i] % all.length]);
  }
  // Fisher-Yates shuffle using crypto RNG
  const shuf = new Uint32Array(length);
  crypto.getRandomValues(shuf);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = shuf[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export function ItemEditModal({
  item,
  onClose,
  onSave,
  onDelete,
  busy,
}: ItemEditModalProps) {
  const [loadingSecret, setLoadingSecret] = useState(false);
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [totp, setTotp] = useState("");
  const [urisText, setUrisText] = useState("");
  const [folderName, setFolderName] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [notes, setNotes] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);

  useEffect(() => {
    if (!item) {
      // Clear sensitive form fields from React memory immediately when closed
      setPassword("");
      setTotp("");
      setNotes("");
      setShowPassword(false);
      setConfirmDelete(false);
      return;
    }

    setName(item.name);
    setUsername(item.username);
    setUrisText(item.uris.join("\n"));
    setFolderName(item.folderName ?? "");
    setFavorite(item.favorite);
    setShowPassword(false);
    setConfirmDelete(false);

    let active = true;
    setLoadingSecret(true);
    revealItemSecret(item.id)
      .then((secret) => {
        if (!active) return;
        setPassword(secret.password);
        setTotp(secret.totp ?? "");
        setNotes(secret.notes ?? "");
      })
      .finally(() => {
        if (active) setLoadingSecret(false);
      });

    return () => {
      active = false;
    };
  }, [item]);

  useEffect(() => {
    if (!confirmDelete) return;
    const t = window.setTimeout(() => setConfirmDelete(false), 3500);
    return () => window.clearTimeout(t);
  }, [confirmDelete]);

  if (!item) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!item || loadingSecret) return;

    const uris = urisText
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

    await onSave(item.id, {
      name: name.trim() || "未命名条目",
      username: username.trim(),
      password,
      totp,
      notes,
      uris,
      folderName: folderName.trim() || null,
      favorite,
    });
    onClose();
  }

  async function handleDeleteClick() {
    if (!item) return;
    if (!confirmDelete) {
      setConfirmDelete(true);
      return;
    }
    await onDelete(item);
    onClose();
  }

  return (
    <div
      className="modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="modal-panel">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
          }}
        >
          <div>
            <div style={{ fontSize: 16, fontWeight: 600 }}>编辑登录条目</div>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
              {item.sourceLabel} · 保存后可随时撤销，改密时旧密码自动归档至历史记录
            </div>
          </div>
          <button
            className="btn btn-icon"
            onClick={onClose}
            disabled={busy}
            title="关闭"
          >
            <X size={15} />
          </button>
        </div>

        {loadingSecret ? (
          <div style={{ padding: "32px 0", textAlign: "center", color: "var(--text-secondary)", fontSize: 13 }}>
            正在从 Rust 后端按需读取条目详情...
          </div>
        ) : (
          <form
            onSubmit={handleSubmit}
            style={{ display: "flex", flexDirection: "column", gap: 12 }}
          >
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
              <div className="field-row">
                <label className="field-label" htmlFor="edit-name">
                  条目名称
                </label>
                <input
                  id="edit-name"
                  className="input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                />
              </div>

              <div className="field-row">
                <label className="field-label" htmlFor="edit-username">
                  用户名 / 邮箱
                </label>
                <input
                  id="edit-username"
                  className="input mono"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="可留空"
                />
              </div>
            </div>

            <div className="field-row">
              <label className="field-label" htmlFor="edit-password">
                密码
              </label>
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  id="edit-password"
                  className="input mono"
                  style={{ flex: 1 }}
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="留空表示无密码 / 纯 Passkey"
                />
                <button
                  type="button"
                  className="btn btn-icon"
                  onClick={() => setShowPassword((v) => !v)}
                  title={showPassword ? "隐藏密码" : "显示密码"}
                >
                  {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setPassword(generateStrongPassword(20));
                    setShowPassword(true);
                  }}
                  title="生成 20 位高强度随机密码"
                >
                  <Dices size={14} />
                  随机强密
                </button>
              </div>
            </div>

            <div className="field-row">
              <label className="field-label" htmlFor="edit-totp">
                TOTP 2FA 密钥或 otpauth:// URI（可选）
              </label>
              <input
                id="edit-totp"
                className="input mono"
                value={totp}
                onChange={(e) => setTotp(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP 或 otpauth://totp/..."
              />
            </div>

            <div className="field-row">
              <label className="field-label" htmlFor="edit-uris">
                关联网址（每行一个 URL）
              </label>
              <textarea
                id="edit-uris"
                className="input mono"
                rows={3}
                value={urisText}
                onChange={(e) => setUrisText(e.target.value)}
                placeholder="https://example.com/login"
                style={{ resize: "vertical" }}
              />
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr auto", gap: 12, alignItems: "end" }}>
              <div className="field-row">
                <label className="field-label" htmlFor="edit-folder">
                  文件夹（可选）
                </label>
                <input
                  id="edit-folder"
                  className="input"
                  value={folderName}
                  onChange={(e) => setFolderName(e.target.value)}
                  placeholder="如：工作、金融、社交"
                />
              </div>

              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                  fontSize: 13,
                  color: "var(--text-secondary)",
                  paddingBottom: 9,
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={favorite}
                  onChange={(e) => setFavorite(e.target.checked)}
                />
                设为收藏
              </label>
            </div>

            <div className="field-row">
              <label className="field-label" htmlFor="edit-notes">
                备注（可选）
              </label>
              <textarea
                id="edit-notes"
                className="input"
                rows={3}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="备注信息..."
                style={{ resize: "vertical" }}
              />
            </div>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                paddingTop: 8,
                borderTop: "1px solid var(--border-subtle)",
              }}
            >
              <button
                type="button"
                className="btn btn-danger btn-sm"
                onClick={handleDeleteClick}
                disabled={busy}
              >
                <Trash2 size={13} />
                {confirmDelete ? "再次点击确认删除" : "删除此条目"}
              </button>

              <div style={{ display: "flex", gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={onClose}
                  disabled={busy}
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={busy}
                >
                  <Save size={14} />
                  保存修改
                </button>
              </div>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}

/** Reusable inline Edit + 2-click safe Delete buttons for any item card/row. */
export function ItemRowActions({
  item,
  onEdit,
  onDelete,
  busy = false,
}: {
  item: MaskedItemDto;
  onEdit: (item: MaskedItemDto) => void;
  onDelete: (item: MaskedItemDto) => Promise<void>;
  busy?: boolean;
}) {
  const [confirming, setConfirming] = useState(false);

  useEffect(() => {
    if (!confirming) return;
    const t = window.setTimeout(() => setConfirming(false), 3000);
    return () => window.clearTimeout(t);
  }, [confirming]);

  async function handleDelete() {
    if (!confirming) {
      setConfirming(true);
      return;
    }
    setConfirming(false);
    await onDelete(item);
  }

  return (
    <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
      <button
        type="button"
        className="btn btn-icon"
        onClick={() => onEdit(item)}
        disabled={busy}
        title="编辑此条目"
      >
        <Pencil size={13} />
      </button>
      <button
        type="button"
        className={`btn ${confirming ? "btn-danger btn-xs" : "btn-icon"}`}
        onClick={handleDelete}
        disabled={busy}
        title={confirming ? "再次点击确认删除（支持撤销）" : "删除此条目"}
      >
        <Trash2 size={13} />
        {confirming && "确认删?"}
      </button>
    </div>
  );
}
