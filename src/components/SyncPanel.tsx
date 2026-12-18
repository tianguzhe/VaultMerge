import { PullReport } from "./PullReport";
import { formatRevision } from "../recentItems";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  CloudDownload,
  CloudOff,
  CloudUpload,
  FolderPlus,
  HardDrive,
  KeyRound,
  Lock,
  PlusCircle,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Wrench,
} from "lucide-react";
import {
  pickBackupDirectory,
  syncDisconnect,
  syncExecuteWriteback,
  syncLogin,
  syncPreviewDiff,
  syncPull,
  syncRepairUriChecksums,
  syncRestoreTrash,
} from "../api";
import type {
  SyncConnectionStatusDto,
  SyncDiffItemDto,
  SyncDiffPlanDto,
  SyncWritebackResultDto,
  TwoFactorProviderDto,
  VaultSnapshotDto,
} from "../types";

interface SyncPanelProps {
  busy: boolean;
  setBusy: (working: boolean) => void;
  connection: SyncConnectionStatusDto;
  snapshotVersion: number;
  onConnectionChange: (conn: SyncConnectionStatusDto) => void;
  onSnapshotUpdate: (snap: VaultSnapshotDto) => void;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
}

export function SyncPanel({
  busy, setBusy,
  connection,
  snapshotVersion,
  onConnectionChange,
  onSnapshotUpdate,
  onNotify,
}: SyncPanelProps) {
  const [serverUrl, setServerUrl] = useState(
    connection.serverUrl || "https://"
  );
  const [email, setEmail] = useState(connection.email || "");
  const [masterPassword, setMasterPassword] = useState("");
  const [twoFactorProviders, setTwoFactorProviders] = useState<
    TwoFactorProviderDto[]
  >([]);
  const [selected2fa, setSelected2fa] = useState<number | null>(null);
  const [twoFactorCode, setTwoFactorCode] = useState("");
  const previewVersion = useRef(0);

  const [diffPlan, setDiffPlan] = useState<SyncDiffPlanDto | null>(null);
  const [backupAction, setBackupAction] = useState<"repair" | "write" | null>(null);
  const [backupDir, setBackupDir] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [trashExpanded, setTrashExpanded] = useState(false);
  const [lastWriteback, setLastWriteback] =
    useState<SyncWritebackResultDto | null>(null);
  // Two-click confirmation before a refresh discards un-written local edits (key = action).
  const [discardArmed, setDiscardArmed] = useState<string | null>(null);
  const pendingLocalChanges = diffPlan?.pendingLocalChanges ?? 0;

  useEffect(() => {
    if (!discardArmed) return;
    const t = window.setTimeout(() => setDiscardArmed(null), 4000);
    return () => window.clearTimeout(t);
  }, [discardArmed]);

  /**
   * Returns true when the action may proceed. With pending local edits the first click only
   * arms the confirmation; the backend re-checks and refuses unless discard was confirmed.
   */
  function confirmDiscardIfPending(actionKey: string, actionLabel: string): boolean {
    if (pendingLocalChanges === 0 || discardArmed === actionKey) {
      setDiscardArmed(null);
      return true;
    }
    setDiscardArmed(actionKey);
    onNotify(
      `本地有 ${pendingLocalChanges} 项针对云端条目的修改尚未回写，${actionLabel}会丢弃它们。确认放弃请在 4 秒内再次点击。`,
      "error"
    );
    return false;
  }

  // Scrub transient login form secrets from WebView state if user leaves this view
  useEffect(() => {
    return () => {
      setMasterPassword("");
      setTwoFactorCode("");
    };
  }, []);

  const refreshDiff = useCallback(async () => {
    const version = ++previewVersion.current;
    setConfirmed(false);
    setDiscardArmed(null);
    setBackupAction(null);
    setDiffPlan(null);
    if (!connection.connected) {
      return;
    }
    try {
      const plan = await syncPreviewDiff();
      if (version === previewVersion.current) setDiffPlan(plan);
    } catch (e) {
      if (version !== previewVersion.current) return;
      setDiffPlan(null);
      onNotify(`生成变更预览失败: ${String(e)}`, "error");
    }
  }, [connection.connected, onNotify]);

  useEffect(() => {
    if (connection.connected && connection.lastSyncedAt) {
      void refreshDiff();
    } else if (!connection.connected) {
      previewVersion.current++;
      setDiffPlan(null);
      setLastWriteback(null);
    }
  }, [connection.connected, connection.lastSyncedAt, snapshotVersion, refreshDiff]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    if (!serverUrl.trim() || !email.trim() || !masterPassword) {
      onNotify("请完整填写服务器地址、邮箱和主密码", "error");
      return;
    }
    setBusy(true);
    try {
      const resp = await syncLogin({
        serverUrl: serverUrl.trim(),
        email: email.trim(),
        masterPassword,
        twoFactorProvider: selected2fa,
        twoFactorToken: twoFactorCode.trim() || null,
      });

      if (resp.status === "two_factor_required") {
        setTwoFactorProviders(resp.twoFactorProviders);
        const firstSupported = resp.twoFactorProviders.find((p) => p.supported);
        setSelected2fa(firstSupported?.code ?? resp.twoFactorProviders[0]?.code ?? 0);
        onNotify("该账号已开启两步验证（2FA），请输入验证码后继续登录", "info");
        return;
      }

      // Immediately clear master password & 2FA code from WebView memory
      setMasterPassword("");
      setTwoFactorCode("");
      setTwoFactorProviders([]);
      setSelected2fa(null);
      onConnectionChange(resp.connection);
      onNotify("认证成功！正在拉取并本地解密个人密码库...", "success");

      // Automatically pull vault right after successful authentication
      const pulled = await syncPull();
      onConnectionChange(pulled.connection);
      onSnapshotUpdate(pulled.snapshot);
      onNotify(
        pulled.reconnectKeptCount > 0
          ? `拉取完成：${pulled.connection.pulledLoginCount} 条个人登录已载入；上次连接中有 ${pulled.reconnectKeptCount} 条本地修改或云端已删除的条目被保留，请在下方变更清单中核对`
          : `拉取完成：${pulled.connection.pulledLoginCount} 条个人登录已解密载入工作台`,
        "success"
      );
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  async function handlePull() {
    if (!confirmDiscardIfPending("pull", "重新拉取")) return;
    setBusy(true);
    try {
      const pulled = await syncPull(pendingLocalChanges > 0);
      onConnectionChange(pulled.connection);
      onSnapshotUpdate(pulled.snapshot);
      setLastWriteback(null);
      onNotify(
        `已拉取最新云端密码库（${pulled.connection.pulledLoginCount} 条登录）`,
        "success"
      );
    } catch (err) {
      onNotify(String(err), "error");
      // The backend may have refused because of local changes the cached preview missed;
      // refresh it so the two-click discard confirmation sees the real count.
      void refreshDiff();
    } finally {
      setBusy(false);
    }
  }

  async function handleDisconnect() {
    setBusy(true);
    try {
      const status = await syncDisconnect();
      onConnectionChange(status);
      setDiffPlan(null);
      setLastWriteback(null);
      setMasterPassword("");
      setTwoFactorCode("");
      onNotify("已断开服务器连接并擦除 Rust 内存中的 Token 与对称密钥", "info");
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleChooseBackupDir() {
    try {
      const dir = await pickBackupDirectory();
      if (dir) setBackupDir(dir);
    } catch (error) {
      onNotify(String(error), "error");
    }
  }

  async function handleRestoreTrash(serverIds: string[]) {
    const key = `restore:${serverIds.join(",")}`;
    if (!confirmDiscardIfPending(key, "恢复后自动重新拉取")) return;
    setBusy(true);
    try {
      const res = await syncRestoreTrash(serverIds, pendingLocalChanges > 0);
      onConnectionChange(res.connection);
      onSnapshotUpdate(res.snapshot);
      if (res.result.errors.length === 0) {
        onNotify(
          `已从服务器回收站原样恢复 ${res.result.restoredCount} 条记录（含全部 Passkey）并重新拉取完毕`,
          "success"
        );
      } else {
        onNotify(
          `已恢复 ${res.result.restoredCount} 条，但有 ${res.result.errors.length} 条失败: ${res.result.errors[0]}`,
          "error"
        );
      }
    } catch (err) {
      onNotify(String(err), "error");
      void refreshDiff(); // same reason as in handlePull
    } finally {
      setBusy(false);
    }
  }

  async function handleRepairUriChecksums(password: string) {
    setBusy(true);
    try {
      const res = await syncRepairUriChecksums(backupDir, password);
      onConnectionChange(res.connection);
      onSnapshotUpdate(res.snapshot);
      setLastWriteback(res.result);
      if (res.result.errors.length === 0) {
        onNotify(
          `已批量补齐 ${res.result.updatedCount} 条记录的云端 uriChecksum 校验，在 Bitwarden 客户端同步后即可正常显示网址`,
          "success"
        );
      } else {
        onNotify(
          `批量修复完成（更新 ${res.result.updatedCount} 条），但有 ${res.result.errors.length} 条警告，请查看详情`,
          "error"
        );
      }
      await refreshDiff();
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleExecuteWriteback(password: string) {
    if (!confirmed) return;
    setBusy(true);
    try {
      const res = await syncExecuteWriteback(backupDir, password);
      onConnectionChange(res.connection);
      onSnapshotUpdate(res.snapshot);
      setLastWriteback(res.result);
      setConfirmed(false);
      if (res.result.errors.length === 0) {
        onNotify(
          `安全回写完成：新增 ${res.result.createdCount}、更新 ${res.result.updatedCount}、移入回收站 ${res.result.trashedCount}`,
          "success"
        );
      } else {
        onNotify(
          `回写完成但有 ${res.result.errors.length} 条警告，请查看下方详情`,
          "error"
        );
      }
      await refreshDiff();
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  if (!connection.connected) {
    return (
      <div style={{ maxWidth: 620, margin: "0 auto", display: "flex", flexDirection: "column", gap: 18 }}>
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Cloud size={20} color="var(--accent)" />
            <div>
              <div style={{ fontSize: 16, fontWeight: 600 }}>
                连接 Bitwarden / Vaultwarden 服务器
              </div>
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
                原生 Rust 客户端，自动探测 PBKDF2 / Argon2id 参数并支持两步验证（2FA）
              </div>
            </div>
          </div>

          <form
            onSubmit={handleLogin}
            style={{ display: "flex", flexDirection: "column", gap: 13 }}
          >
            <div className="field-row">
              <label className="field-label" htmlFor="bw-server">
                服务器地址（支持自托管 Vaultwarden 或官方 Bitwarden）
              </label>
              <input
                id="bw-server"
                className="input mono"
                type="url"
                placeholder="https://vault.example.com"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                required
              />
            </div>

            <div className="field-row">
              <label className="field-label" htmlFor="bw-email">
                账号邮箱
              </label>
              <input
                id="bw-email"
                className="input"
                type="email"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="field-row">
              <label className="field-label" htmlFor="bw-password">
                主密码（仅用于本地派生密钥，绝不上传明文或落盘）
              </label>
              <input
                id="bw-password"
                className="input"
                type="password"
                placeholder="输入你的 Bitwarden 主密码"
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                required
              />
            </div>

            {twoFactorProviders.length > 0 && (
              <div
                style={{
                  padding: 14,
                  borderRadius: 10,
                  background: "var(--selection)",
                  border: "1px solid var(--selection-border)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                <div style={{ fontSize: 13, fontWeight: 600, display: "flex", alignItems: "center", gap: 6, color: "var(--accent)" }}>
                  <KeyRound size={15} />
                  需要两步验证（2FA）
                </div>
                <select
                  className="input"
                  value={selected2fa ?? 0}
                  onChange={(e) => setSelected2fa(Number(e.target.value))}
                >
                  {twoFactorProviders.map((p) => (
                    <option key={p.code} value={p.code} disabled={!p.supported}>
                      {p.label}
                    </option>
                  ))}
                </select>
                <input
                  className="input mono"
                  type="text"
                  inputMode="numeric"
                  placeholder="输入 6 位动态验证码"
                  value={twoFactorCode}
                  onChange={(e) => setTwoFactorCode(e.target.value)}
                  autoFocus
                />
              </div>
            )}

            <button
              type="submit"
              className="btn btn-primary"
              disabled={busy}
              style={{ marginTop: 4 }}
            >
              <CloudDownload size={15} />
              {busy ? "正在本地派生密钥并认证..." : "登录并拉取密码库"}
            </button>
          </form>
        </div>

        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ fontSize: 13.5, fontWeight: 600, color: "var(--accent)", display: "flex", alignItems: "center", gap: 7 }}>
            <Lock size={14} />
            端到端零信任安全保障
          </div>
          <div style={{ fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.7 }}>
            • 通过 <span className="mono">/identity/accounts/prelogin</span> 自动识别 PBKDF2-SHA256 与 Argon2id 参数。<br />
            • 本地完成主密钥派生、HKDF-Expand 与 AES-256-CBC-HMAC 认证加解密；主密码派生后立即调用 <span className="mono">zeroize()</span> 擦除。<br />
            • 仅同步个人库条目，自动保护并跳过组织（Organization）条目，防止误改共享凭据。<br />
            • 回写服务器前<strong>强制自动落盘一份 加密快照</strong>，且重复条目默认移入服务器回收站（Soft Delete）而非硬删除。
          </div>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {backupAction && <BackupPrompt dir={backupDir} choose={handleChooseBackupDir}
        action={backupAction} cancel={() => setBackupAction(null)}
        submit={password => {
          setBackupAction(null);
          if (backupAction === "repair") void handleRepairUriChecksums(password);
          else void handleExecuteWriteback(password);
        }} />}
      {/* Connection status card */}
      <div
        className="card"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 14,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span className="pill pill-emerald">
              <ShieldCheck size={12} /> 已安全连接
            </span>
            <strong className="mono" style={{ fontSize: 14 }}>
              {connection.serverUrl}
            </strong>
            <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>
              ({connection.email})
            </span>
          </div>
          <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
            已拉取个人登录 <strong>{connection.pulledLoginCount}</strong> 条
            {connection.orgSkippedCount > 0 && (
              <> · 已安全跳过组织条目 {connection.orgSkippedCount} 条</>
            )}
            {connection.undecryptableSkippedCount > 0 && (
              <span
                style={{ color: "var(--warning)" }}
                title={connection.firstDecryptError ?? undefined}
              >
                {" "}
                · ⚠️ {connection.undecryptableSkippedCount} 条因解密失败已跳过（不会被回写或移入回收站）
              </span>
            )}
            {connection.lastSyncedAt && (
              <>
                {" "}
                · 最近同步：
                <span className="mono">
                  {formatRevision(connection.lastSyncedAt)}
                </span>
              </>
            )}
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button className="btn btn-sm" onClick={handlePull} disabled={busy}>
            <CloudDownload size={14} />
            {discardArmed === "pull"
              ? `再次点击：放弃 ${pendingLocalChanges} 项本地修改并拉取`
              : "重新拉取云端库"}
          </button>
          <button className="btn btn-sm" onClick={refreshDiff} disabled={busy}>
            <RefreshCw size={14} />
            刷新差异清单
          </button>
          <button
            className="btn btn-danger btn-sm"
            onClick={handleDisconnect}
            disabled={busy}
          >
            <CloudOff size={14} />
            断开并擦除密钥
          </button>
        </div>
      </div>

      {connection.lastSyncedAt && <PullReport key={connection.pullActivity?.pulledAt} report={connection.pullActivity} />}

      {/* One-click batch repair for missing uriChecksum on server */}
      {connection.missingUriChecksumCount > 0 && (
        <div
          className="card"
          style={{
            borderColor: "var(--warning)",
            background: "var(--bg-elevated)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 14,
            flexWrap: "wrap",
          }}
        >
          <div style={{ flex: 1, minWidth: 260 }}>
            <div style={{ fontSize: 14, fontWeight: 600, display: "flex", alignItems: "center", gap: 7, color: "var(--warning)" }}>
              <Wrench size={15} />
              检测到云端有 {connection.missingUriChecksumCount} 条登录缺少 URI 校验（uriChecksum）
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4, lineHeight: 1.55 }}>
              新版 Bitwarden 客户端需要 <span className="mono">uriChecksum</span> 才会正常显示网址（Website URI）。无需逐条重新编辑，输入独立备份口令后，先保存加密快照，再批量补齐。
            </div>
          </div>
          <button
            className="btn btn-primary btn-sm"
            onClick={() => setBackupAction("repair")}
            disabled={busy}
          >
            <Wrench size={13} />
            一键批量修复（{connection.missingUriChecksumCount} 条）
          </button>
        </div>
      )}

      {/* Server Trash 1-click Restore Card (Collapsed by default) */}
      {connection.trashedItems.length > 0 && (
        <div
          className="card"
          style={{
            borderColor: "var(--action)",
            display: "flex",
            flexDirection: "column",
            gap: trashExpanded ? 12 : 0,
            padding: trashExpanded ? 18 : "13px 18px",
          }}
        >
          <div
            role="button"
            tabIndex={0}
            onClick={() => setTrashExpanded((v) => !v)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setTrashExpanded((v) => !v);
              }
            }}
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
              cursor: "pointer",
              userSelect: "none",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
              {trashExpanded ? (
                <ChevronDown size={16} color="var(--text-secondary)" style={{ flexShrink: 0 }} />
              ) : (
                <ChevronRight size={16} color="var(--text-secondary)" style={{ flexShrink: 0 }} />
              )}
              <div>
                <div style={{ fontSize: 14, fontWeight: 600, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <RotateCcw size={14} color="var(--accent)" />
                  服务器回收站可恢复条目（{connection.trashedItems.length} 条）
                  <span style={{ fontSize: 11.5, fontWeight: 400, color: "var(--text-muted)" }}>
                    {trashExpanded ? "点击收起" : "点击展开查看或逐条恢复"}
                  </span>
                </div>
                {trashExpanded && (
                  <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 3 }}>
                    调用 Vaultwarden <span className="mono">/restore</span> 接口原样恢复（保留原始 UUID、Passkey 与全部字段）
                  </div>
                )}
              </div>
            </div>

            <div
              style={{ display: "flex", alignItems: "center", gap: 8 }}
              onClick={(e) => e.stopPropagation()}
            >
              <button
                className="btn btn-sm"
                onClick={() => setTrashExpanded((v) => !v)}
              >
                {trashExpanded ? "收起" : "展开"}
              </button>
              <button
                className="btn btn-primary btn-sm"
                onClick={() => handleRestoreTrash([])}
                disabled={busy}
              >
                <RotateCcw size={13} />
                一键恢复全部（{connection.trashedItems.length} 条）
              </button>
            </div>
          </div>

          {trashExpanded && (
            <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 240, overflowY: "auto" }}>
              {connection.trashedItems.map((t) => (
                <div
                  key={t.serverId}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    padding: "7px 10px",
                    borderRadius: 8,
                    background: "var(--bg-canvas)",
                    border: "1px solid var(--border-subtle)",
                    fontSize: 12.5,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: 1 }}>
                    <strong className="truncate" title={t.name}>{t.name}</strong>
                    <span
                      className="mono truncate"
                      style={{ color: "var(--text-secondary)" }}
                      title={t.username || "（无用户名）"}
                    >
                      {t.username || "（无用户名）"}
                    </span>
                    {t.passkeyCount > 0 && (
                      <span className="pill pill-emerald">
                        <KeyRound size={11} /> Passkey ×{t.passkeyCount}
                      </span>
                    )}
                    {t.hasTotp && <span className="pill pill-emerald">2FA</span>}
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)", whiteSpace: "nowrap", flexShrink: 0 }}>
                      {t.deletedDate.slice(0, 19).replace("T", " ")}
                    </span>
                  </div>
                  <button
                    className="btn btn-sm"
                    onClick={() => handleRestoreTrash([t.serverId])}
                    disabled={busy}
                  >
                    恢复
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Writeback result banner */}
      {lastWriteback && (
        <div
          className="card"
          style={{
            borderColor:
              lastWriteback.errors.length === 0
                ? "var(--action)"
                : "var(--warning)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ fontSize: 14, fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
            <CheckCircle2 size={16} color="var(--accent)" />
            回写同步已执行：新增文件夹 {lastWriteback.foldersCreated} · 新增条目{" "}
            {lastWriteback.createdCount} · 更新条目 {lastWriteback.updatedCount} · 移入回收站{" "}
            {lastWriteback.trashedCount}
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.5, wordBreak: "break-all" }}>
            写前加密快照已保存至：
            <span className="mono" style={{ color: "var(--accent)" }}>
              {" "}
              {lastWriteback.backupPath}
            </span>
          </div>
          {lastWriteback.errors.length > 0 && (
            <div style={{ fontSize: 12, color: "var(--warning)", display: "flex", flexDirection: "column", gap: 3 }}>
              {lastWriteback.errors.map((err, i) => (
                <div key={i}>• {err}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Diff preview & confirmation */}
      {diffPlan && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
            <div style={{ fontSize: 15, fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
              <CloudUpload size={16} color="var(--accent)" />
              安全回写变更差异预览
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {diffPlan.foldersToCreate.length > 0 && (
                <span className="pill pill-primary">
                  <FolderPlus size={11} /> +{diffPlan.foldersToCreate.length} 新文件夹
                </span>
              )}
              <span className="pill pill-emerald">
                <PlusCircle size={11} /> +{diffPlan.creates.length} 新增
              </span>
              <span className="pill pill-amber">
                ~{diffPlan.updates.length} 更新
              </span>
              <span className="pill pill-rose">
                <Trash2 size={11} /> {diffPlan.trashes.length} 移入回收站
              </span>
              <span className="pill">={diffPlan.unchangedCount} 无变化</span>
            </div>
          </div>

          {!diffPlan.hasChanges ? (
            <div className="empty-state" style={{ padding: "32px 12px" }}>
              <CheckCircle2 size={32} color="var(--accent)" />
              <div style={{ fontSize: 14, fontWeight: 600, color: "var(--text-primary)" }}>
                本地工作台与云端密码库已完全一致
              </div>
              <div style={{ fontSize: 12.5 }}>
                你可以在「多源导入」叠加导入 Apple / 1Password 导出文件，并在「重复与冲突」合并后再回来预览回写差异。
              </div>
            </div>
          ) : (
            <>
              {diffPlan.foldersToCreate.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <div className="field-label">
                    将新建文件夹 ({diffPlan.foldersToCreate.length})
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {diffPlan.foldersToCreate.map((f) => (
                      <span key={f} className="pill pill-primary">
                        {f}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {diffPlan.creates.length > 0 && (
                <DiffSection
                  title={`新增条目 (${diffPlan.creates.length})`}
                  badgeClass="pill-emerald"
                  items={diffPlan.creates}
                />
              )}

              {diffPlan.updates.length > 0 && (
                <DiffSection
                  title={`更新已有条目 (${diffPlan.updates.length})`}
                  badgeClass="pill-amber"
                  items={diffPlan.updates}
                />
              )}

              {diffPlan.trashes.length > 0 && (
                <DiffSection
                  title={`移入回收站 / Soft Delete (${diffPlan.trashes.length})`}
                  badgeClass="pill-rose"
                  items={diffPlan.trashes}
                />
              )}

              {diffPlan.duplicateServerRefs.length > 0 && (
                <DiffSection
                  title={`⚠️ 同一云端条目对应多条本地记录 (${diffPlan.duplicateServerRefs.length}) — 回写已禁用，请先在「重复与冲突」页合并或删除多余副本`}
                  badgeClass="pill-rose"
                  items={diffPlan.duplicateServerRefs.flatMap((d) => d.localItems)}
                />
              )}

              {/* Mandatory Pre-Sync Backup + Confirmation Bar */}
              <div
                style={{
                  borderTop: "1px solid var(--border-subtle)",
                  paddingTop: 14,
                  display: "flex",
                  flexDirection: "column",
                  gap: 12,
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                    flexWrap: "wrap",
                    padding: "10px 12px",
                    borderRadius: 8,
                    background: "var(--bg-canvas)",
                    border: "1px solid var(--border-subtle)",
                    fontSize: 12.5,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                    <HardDrive size={15} color="var(--accent)" />
                    <span style={{ color: "var(--text-secondary)" }}>
                      写前加密快照目录：
                      <span className="mono" style={{ color: "var(--text-primary)" }}>
                        {" "}
                        {backupDir ?? "默认应用数据目录/presync-backups"}
                      </span>
                    </span>
                  </div>
                  <button
                    className="btn btn-sm"
                    onClick={handleChooseBackupDir}
                    disabled={busy}
                  >
                    更改备份目录
                  </button>
                </div>

                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                    flexWrap: "wrap",
                  }}
                >
                  <label
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 8,
                      fontSize: 13,
                      color: "var(--text-primary)",
                      cursor: "pointer",
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={confirmed}
                      onChange={(e) => setConfirmed(e.target.checked)}
                    />
                    <AlertTriangle size={14} color="var(--warning)" />
                    我已核对以上变更清单，同意先落盘本地快照备份再安全回写服务器
                  </label>

                  <button
                    className="btn btn-primary"
                    disabled={busy || !confirmed || diffPlan.duplicateServerRefs.length > 0}
                    onClick={() => setBackupAction("write")}
                  >
                    <CloudUpload size={15} />
                    {busy ? "正在备份并加密回写..." : "确认安全回写同步"}
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function DiffSection({
  title,
  badgeClass,
  items,
}: {
  title: string;
  badgeClass: string;
  items: SyncDiffItemDto[];
}) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <div className="field-label">{title}</div>
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 6,
          maxHeight: 240,
          overflowY: "auto",
        }}
      >
        {items.map((it, idx) => (
          <div
            key={`${it.localId ?? it.serverId ?? idx}`}
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 6,
              padding: "9px 12px",
              borderRadius: 8,
              background: "var(--bg-canvas)",
              border: it.dataLossWarning
                ? "1px solid var(--warning)"
                : "1px solid var(--border-subtle)",
              fontSize: 12.5,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: "1 1 220px" }}>
                <strong className="truncate" title={it.siteDisplay}>{it.siteDisplay}</strong>
                <span className="mono truncate" style={{ color: "var(--text-secondary)" }} title={it.username || "（无用户名）"}>
                  {it.username || "（无用户名）"}
                </span>
                <span className="truncate" style={{ color: "var(--text-muted)" }} title={it.name}>
                  · {it.name}
                </span>
              </div>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
                {it.changes.map((c, ci) => (
                  <span key={ci} className={`pill ${badgeClass}`}>
                    {c}
                  </span>
                ))}
              </div>
            </div>
            {it.beforeSummary && (
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", lineHeight: 1.5 }}>
                变更前：{it.beforeSummary}
              </div>
            )}
            {it.afterSummary && (
              <div className="mono" style={{ fontSize: 11.5, color: "var(--accent)", lineHeight: 1.5 }}>
                变更后：{it.afterSummary}
              </div>
            )}
            {it.dataLossWarning && (
              <div style={{ fontSize: 12, color: "var(--warning)", fontWeight: 600 }}>
                ⚠️ 数据风险警示：{it.dataLossWarning}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function BackupPrompt({ dir, action, choose, cancel, submit }: {
  dir: string | null;
  action: "repair" | "write";
  choose: () => void;
  cancel: () => void;
  submit: (password: string) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState("");
  useEffect(() => { dialog.current?.showModal(); }, []);
  const label = action === "repair" ? "修复网址校验" : "回写服务器";
  return <dialog ref={dialog} className="organize local-vault" aria-labelledby="backup-title" onCancel={cancel}>
    <h2 id="backup-title"><ShieldCheck size={19} />{label}前保存加密快照</h2>
    <span>请设置独立口令，每次操作需输入，遗失无法找回。备份失败将停止写入。每个目录按账号保留最近 10 份自动快照。</span>
    <div style={{ overflowWrap: "anywhere" }}>{dir ?? "默认应用数据目录/presync-backups"}</div>
    <button className="btn btn-sm" onClick={choose}>更改备份目录</button>
    <form onSubmit={event => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      const password = String(data.get("password") ?? "");
      if (Array.from(password.trim()).length < 12 || password !== data.get("confirm")) {
        setError("请使用至少 12 个字符的口令，并确保两次输入一致。");
        return;
      }
      event.currentTarget.reset();
      submit(password);
    }}>
      <input className="input" name="password" type="password" autoComplete="off" required aria-label="快照口令" placeholder="独立备份口令，至少 12 个字符" />
      <input className="input" name="confirm" type="password" autoComplete="off" required aria-label="确认快照口令" placeholder="再次输入备份口令" />
      {error && <div role="alert">{error}</div>}
      <div className="organize-actions">
        <button className="btn" type="button" onClick={cancel}>取消</button>
        <button className="btn btn-primary">备份并{label}</button>
      </div>
    </form>
  </dialog>;
}
