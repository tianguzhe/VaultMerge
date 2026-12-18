import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  Dices,
  Eye,
  EyeOff,
  KeyRound,
  Pencil,
  Plus,
  RotateCcw,
  Save,
  Scissors,
  Trash2,
  X,
} from "lucide-react";
import { PasswordHistory } from "./PasswordHistory";
import { revealItemSecret } from "../api";
import type { MaskedItemDto, UpdateItemPatch } from "../types";

interface ItemEditModalProps {
  item: MaskedItemDto | null;
  onClose: () => void;
  onSave: (itemId: string, patch: UpdateItemPatch) => Promise<void>;
  onDelete: (item: MaskedItemDto) => Promise<void>;
  busy: boolean;
}

/** Uniform random integer in [0, n) via rejection sampling (no modulo bias). */
function randomIndex(n: number): number {
  // Largest multiple of n that fits in 2^32; values at or above it are redrawn.
  const limit = 2 ** 32 - (2 ** 32 % n);
  const buf = new Uint32Array(1);
  do {
    crypto.getRandomValues(buf);
  } while (buf[0] >= limit);
  return buf[0] % n;
}

function generateStrongPassword(length = 20): string {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%^&*-_=+";
  const all = upper + lower + digits + symbols;
  const pick = (set: string) => set[randomIndex(set.length)];

  const chars: string[] = [pick(upper), pick(lower), pick(digits), pick(symbols)];
  for (let i = 4; i < length; i++) {
    chars.push(pick(all));
  }
  // Fisher-Yates shuffle using crypto RNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function simplifyUriToOrigin(raw: string): string | null {
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const origin = u.origin;
    if (raw.trim() === origin || raw.trim() === `${origin}/`) return null;
    return origin;
  } catch {
    return null;
  }
}

export function ItemEditModal({
  item,
  onClose,
  onSave,
  onDelete,
  busy,
}: ItemEditModalProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState("");
  useLayoutEffect(() => {
    const element = dialog.current;
    if (!element) return;
    element.showModal();
    return () => element.close();
  }, [item?.id]);

  const [loadingSecret, setLoadingSecret] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showSeed, setShowSeed] = useState(false);
  const [totp, setTotp] = useState("");
  const [uriList, setUriList] = useState<string[]>([]);
  const [removedPasskeyFps, setRemovedPasskeyFps] = useState<string[]>([]);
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
      setUriList([]);
      setRemovedPasskeyFps([]);
      setShowPassword(false);
      setConfirmDelete(false);
      return;
    }

    setName(item.name);
    setUsername(item.username);
    setUriList(item.uris.length > 0 ? [...item.uris] : []);
    setRemovedPasskeyFps([]);
    setFolderName(item.folderName ?? "");
    setFavorite(item.favorite);
    setShowPassword(false);
    setConfirmDelete(false);

    let active = true;
    setLoadingSecret(true);
    setLoadFailed(false);
    revealItemSecret(item.id, true)
      .then((secret) => {
        if (!active) return;
        setPassword(secret.password);
        setTotp(secret.totp ?? "");
        setNotes(secret.notes ?? "");
      })
      .catch(() => { if (active) setLoadFailed(true); })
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

  useEffect(() => {
    if (!showSeed && !showPassword) return;
    function hide() { setShowSeed(false); setShowPassword(false); }
    const timeout = window.setTimeout(hide, 20000);
    window.addEventListener("blur", hide);
    document.addEventListener("visibilitychange", hide);
    return () => {
      window.clearTimeout(timeout);
      window.removeEventListener("blur", hide);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [showSeed, showPassword]);

  if (!item) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!item || busy || loadingSecret || loadFailed) return;

    const uris = uriList
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

    setError("");
    try {
      await onSave(item.id, {
        name: name.trim() || "未命名条目",
        username: username.trim(),
        password,
        totp,
        notes,
        uris,
        folderName: folderName.trim() || null,
        favorite,
        removePasskeyFingerprints: removedPasskeyFps,
      });
    } catch (err) {
      setError(String(err));
      return;
    }
    onClose();
  }

  const nonEmptyUriCount = uriList.filter((u) => u.trim().length > 0).length;

  async function handleDeleteClick() {
    if (!item || busy) return;
    if (!confirmDelete) {
      setConfirmDelete(true);
      return;
    }
    setConfirmDelete(false);
    setError("");
    try {
      await onDelete(item);
      onClose();
    } catch (err) {
      setError(String(err));
    }
  }

  return (
    <dialog ref={dialog} className="modal-panel" aria-labelledby="edit-title"
      onCancel={event => { event.preventDefault(); if (!busy) onClose(); }}>
      <div className="edit-content">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
          }}
        >
          <div>
            <div id="edit-title" style={{ fontSize: 16, fontWeight: 600 }}>编辑登录条目</div>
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

        {loadFailed ? <div role="alert">读取条目失败，已停用保存。请关闭后重试。</div> : loadingSecret ? (
          <div style={{ padding: "32px 0", textAlign: "center", color: "var(--text-secondary)", fontSize: 13 }}>
            正在从 Rust 后端按需读取条目详情...
          </div>
        ) : (
          <form autoComplete="off"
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
                  id="edit-password" autoComplete="off" spellCheck={false}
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
              <PasswordHistory key={item.id} itemId={item.id} busy={busy}
                onUse={value => { setShowPassword(false); setPassword(value); }} />
            </div>

            <div className="field-row">
              <label className="field-label" htmlFor="edit-totp">
                TOTP 2FA 密钥或 otpauth:// URI（可选）
              </label>
              <div style={{display: "flex", gap: 8, alignItems: "center"}}>
                <input id="edit-totp" spellCheck={false} className="input mono" autoComplete="off"
                  type={showSeed ? "text" : "password"} style={{flex: 1}} value={totp}
                  onChange={(e) => setTotp(e.target.value)}
                  placeholder="Base32 密钥或 otpauth://totp/..." />
                <button type="button" className="btn btn-sm" onClick={() => setShowSeed(!showSeed)}>
                  {showSeed ? "隐藏密钥" : "显示密钥"}
                </button>
              </div>
            </div>

            {/* Passkey Management Section — always prominently visible right under TOTP */}
            <div className="field-row" style={{ gap: 7 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <span className="field-label">Passkey 通行密钥</span>
                  {(item.passkeys ?? []).length > 0 ? (
                    <span className="pill pill-emerald" style={{ height: 19, fontSize: 11 }}>
                      保留 {(item.passkeys ?? []).length - removedPasskeyFps.length} /{" "}
                      {(item.passkeys ?? []).length}
                    </span>
                  ) : (
                    <span className="pill" style={{ height: 19, fontSize: 11 }}>
                      无
                    </span>
                  )}
                </div>

                {(item.passkeys ?? []).length >= 2 && (
                  <button
                    type="button"
                    className="btn btn-xs btn-danger"
                    onClick={() => {
                      const allFps = (item.passkeys ?? []).map(
                        (p) => p.credentialFingerprint
                      );
                      setRemovedPasskeyFps((prev) =>
                        prev.length === allFps.length ? [] : allFps
                      );
                    }}
                    disabled={busy}
                  >
                    {removedPasskeyFps.length === (item.passkeys ?? []).length
                      ? "恢复全部"
                      : "全部标记移除"}
                  </button>
                )}
              </div>

              {(item.passkeys ?? []).length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {(item.passkeys ?? []).map((pk, idx) => {
                    const markedDelete = removedPasskeyFps.includes(pk.credentialFingerprint);
                    return (
                      <div
                        key={pk.credentialFingerprint}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                          padding: "8px 10px",
                          borderRadius: 8,
                          background: markedDelete ? "var(--danger-bg)" : "var(--bg-canvas)",
                          border: markedDelete ? "1px solid var(--danger)" : "1px solid var(--border-subtle)",
                        }}
                      >
                        <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0, flex: 1 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                              #{idx + 1}
                            </span>
                            <KeyRound size={12} color={markedDelete ? "var(--danger)" : "var(--accent)"} />
                            <span
                              className="mono truncate"
                              style={{
                                fontSize: 12.5,
                                fontWeight: 600,
                                textDecoration: markedDelete ? "line-through" : "none",
                              }}
                            >
                              {pk.rpId || pk.rpName || "未知 rpId"}
                            </span>
                            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                              ID {pk.credentialIdShort}
                            </span>
                          </div>
                          <div className="mono truncate" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                            {pk.userName || "（无 Passkey 用户名）"}
                            {pk.creationDate
                              ? ` · 创建于 ${pk.creationDate.slice(0, 16).replace("T", " ")}`
                              : ""}
                          </div>
                        </div>

                        <button
                          type="button"
                          className={`btn btn-xs ${markedDelete ? "" : "btn-danger"}`}
                          onClick={() =>
                            setRemovedPasskeyFps((prev) =>
                              prev.includes(pk.credentialFingerprint)
                                ? prev.filter((fp) => fp !== pk.credentialFingerprint)
                                : [...prev, pk.credentialFingerprint]
                            )
                          }
                          disabled={busy}
                        >
                          {markedDelete ? (
                            <>
                              <RotateCcw size={11} /> 恢复
                            </>
                          ) : (
                            <>
                              <Trash2 size={11} /> 删除
                            </>
                          )}
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="field-row" style={{ gap: 7 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <span className="field-label">关联网址（Website URI）</span>
                  <span className="pill" style={{ height: 19, fontSize: 11 }}>
                    共 {nonEmptyUriCount} 条
                  </span>
                </div>
                <button
                  type="button"
                  className="btn btn-xs"
                  onClick={() => setUriList((prev) => [...prev, ""])}
                  disabled={busy}
                >
                  <Plus size={12} />
                  添加网址
                </button>
              </div>

              {uriList.length === 0 ? (
                <div
                  style={{
                    padding: "10px 12px",
                    borderRadius: 8,
                    border: "1px dashed var(--border-strong)",
                    background: "var(--bg-canvas)",
                    color: "var(--text-muted)",
                    fontSize: 12,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                  }}
                >
                  <span>暂无关联网址</span>
                  <button
                    type="button"
                    className="btn btn-xs btn-primary"
                    onClick={() => setUriList(["https://"])}
                    disabled={busy}
                  >
                    <Plus size={11} />
                    添加一条
                  </button>
                </div>
              ) : (
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                    maxHeight: 196,
                    overflowY: "auto",
                    paddingRight: 2,
                  }}
                >
                  {uriList.map((uri, idx) => {
                    const simplified = simplifyUriToOrigin(uri);
                    return (
                      <div
                        key={idx}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 6,
                        }}
                      >
                        <span
                          className="mono"
                          style={{
                            fontSize: 11,
                            color: "var(--text-muted)",
                            width: 24,
                            textAlign: "right",
                            flexShrink: 0,
                          }}
                        >
                          #{idx + 1}
                        </span>
                        <input
                          className="input input-sm mono"
                          style={{ flex: 1, minWidth: 0 }}
                          value={uri}
                          title={uri}
                          placeholder="https://example.com"
                          onPaste={(e) => {
                            const text = e.clipboardData.getData("text");
                            if (text.includes("\n")) {
                              e.preventDefault();
                              const lines = text
                                .split(/\r?\n/)
                                .map((l) => l.trim())
                                .filter((l) => l.length > 0);
                              if (lines.length > 0) {
                                setUriList((prev) => [
                                  ...prev.slice(0, idx),
                                  ...lines,
                                  ...prev.slice(idx + 1),
                                ]);
                              }
                            }
                          }}
                          onChange={(e) => {
                            const val = e.target.value;
                            setUriList((prev) =>
                              prev.map((u, i) => (i === idx ? val : u))
                            );
                          }}
                        />
                        {simplified && (
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() =>
                              setUriList((prev) =>
                                prev.map((u, i) => (i === idx ? simplified : u))
                              )
                            }
                            title={`精简为纯域名：${simplified}`}
                            disabled={busy}
                          >
                            <Scissors size={11} />
                            精简
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-icon btn-danger"
                          onClick={() =>
                            setUriList((prev) => prev.filter((_, i) => i !== idx))
                          }
                          title="删除此网址"
                          disabled={busy}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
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

            {error && <div role="alert">{error}</div>}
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
    </dialog>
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
