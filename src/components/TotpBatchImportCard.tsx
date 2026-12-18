import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardPaste,
  FileText,
  KeyRound,
  Link2,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  applyTotpImports,
  clearTotpImportPreview,
  getTotpImportPreview,
  pickTotpFile,
  previewTotpFile,
  previewTotpText,
} from "../api";
import type {
  MaskedItemDto,
  TotpImportActionKind,
  TotpImportDecisionDto,
  TotpImportPreviewDto,
  TotpImportRowDto,
  TotpMatchStatus,
  VaultSnapshotDto,
} from "../types";

interface TotpBatchImportCardProps {
  allLogins: MaskedItemDto[];
  externalPreview: TotpImportPreviewDto | null;
  onExternalPreviewConsumed: () => void;
  onSnapshotUpdate: (next: VaultSnapshotDto) => void;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  busy: boolean;
}

interface RowChoice {
  action: TotpImportActionKind;
  targetItemId: string | null;
}

function defaultChoiceForRow(row: TotpImportRowDto): RowChoice {
  switch (row.status) {
    case "exact_attach":
      return { action: "attach", targetItemId: row.recommendedTargetId };
    case "already_same":
      return { action: "skip", targetItemId: row.recommendedTargetId };
    case "conflict":
      return { action: "skip", targetItemId: row.recommendedTargetId };
    case "ambiguous":
      return row.recommendedTargetId
        ? { action: "attach", targetItemId: row.recommendedTargetId }
        : { action: "skip", targetItemId: null };
    case "unmatched":
      return { action: "skip", targetItemId: null };
  }
}

function statusMeta(status: TotpMatchStatus): {
  label: string;
  pillClass: string;
} {
  switch (status) {
    case "exact_attach":
      return { label: "精准匹配补齐", pillClass: "pill-emerald" };
    case "already_same":
      return { label: "已有相同 2FA", pillClass: "" };
    case "conflict":
      return { label: "已有不同 2FA", pillClass: "pill-rose" };
    case "ambiguous":
      return { label: "多候选需确认", pillClass: "pill-amber" };
    case "unmatched":
      return { label: "未自动匹配", pillClass: "pill-primary" };
  }
}

export function TotpBatchImportCard({
  allLogins,
  externalPreview,
  onExternalPreviewConsumed,
  onSnapshotUpdate,
  onNotify,
  busy,
}: TotpBatchImportCardProps) {
  const [preview, setPreview] = useState<TotpImportPreviewDto | null>(null);
  const [choices, setChoices] = useState<Record<string, RowChoice>>({});
  const [statusFilter, setStatusFilter] = useState<"all" | TotpMatchStatus>(
    "all"
  );
  const [showPasteBox, setShowPasteBox] = useState(false);
  const [pasteText, setPasteText] = useState("");
  const [working, setWorking] = useState(false);

  // Target item picker modal state for binding any row to any vault item
  const [pickerRowId, setPickerRowId] = useState<string | null>(null);
  const [pickerQuery, setPickerQuery] = useState("");

  const loginById = useMemo(() => {
    const map = new Map<string, MaskedItemDto>();
    for (const item of allLogins) {
      map.set(item.id, item);
    }
    return map;
  }, [allLogins]);

  const initPreview = (next: TotpImportPreviewDto) => {
    setPreview(next);
    const nextChoices: Record<string, RowChoice> = {};
    for (const row of next.rows) {
      nextChoices[row.importId] = defaultChoiceForRow(row);
    }
    setChoices(nextChoices);
    setStatusFilter("all");
  };

  // Scrub transient pasted otpauth text if user leaves this tab before submitting
  useEffect(() => {
    return () => {
      setPasteText("");
    };
  }, []);

  // Load any previously staged preview when mounting / switching back to this tab
  useEffect(() => {
    getTotpImportPreview()
      .then((res) => {
        if (res) {
          initPreview(res);
        }
      })
      .catch(() => {});
  }, []);

  // Accept preview passed from drag-and-drop `.txt` file on ImportPanel
  useEffect(() => {
    if (externalPreview) {
      initPreview(externalPreview);
      onExternalPreviewConsumed();
    }
  }, [externalPreview, onExternalPreviewConsumed]);

  async function handleChooseFile() {
    const path = await pickTotpFile();
    if (!path) return;
    setWorking(true);
    try {
      const res = await previewTotpFile(path);
      initPreview(res);
      onNotify(
        `已解析 ${res.parsedCount} 条 TOTP（来自 ${res.sourceLabel}），请核对匹配结果后确认应用`,
        "success"
      );
    } catch (e) {
      onNotify(String(e), "error");
    } finally {
      setWorking(false);
    }
  }

  async function handleParsePaste() {
    const trimmed = pasteText.trim();
    if (!trimmed) return;
    setWorking(true);
    try {
      const res = await previewTotpText(trimmed);
      // Immediately clear plaintext textarea state from WebView memory
      setPasteText("");
      setShowPasteBox(false);
      initPreview(res);
      onNotify(
        `已解析 ${res.parsedCount} 条 TOTP（已清空输入区），请核对匹配结果后确认应用`,
        "success"
      );
    } catch (e) {
      onNotify(String(e), "error");
    } finally {
      setWorking(false);
    }
  }

  async function handleClearPreview() {
    setWorking(true);
    try {
      await clearTotpImportPreview();
      setPreview(null);
      setChoices({});
      onNotify("已清空待导入 TOTP 批次并擦除内存", "info");
    } catch (e) {
      onNotify(String(e), "error");
    } finally {
      setWorking(false);
    }
  }

  async function handleApply() {
    if (!preview) return;
    setWorking(true);
    try {
      const decisions: TotpImportDecisionDto[] = preview.rows.map((row) => {
        const ch = choices[row.importId] ?? defaultChoiceForRow(row);
        return {
          importId: row.importId,
          action: ch.action,
          targetItemId: ch.targetItemId,
        };
      });
      const res = await applyTotpImports(decisions);
      onSnapshotUpdate(res.snapshot);
      setPreview(null);
      setChoices({});
      const s = res.summary;
      const parts: string[] = [];
      if (s.attachedCount > 0) parts.push(`补齐 ${s.attachedCount} 条`);
      if (s.backupAddedCount > 0) parts.push(`新增备用 2FA ${s.backupAddedCount} 条`);
      if (s.overwrittenCount > 0) parts.push(`归档替换 ${s.overwrittenCount} 条`);
      if (s.createdCount > 0) parts.push(`新建 ${s.createdCount} 条`);
      if (s.skippedCount > 0) parts.push(`跳过 ${s.skippedCount} 条`);
      onNotify(
        `TOTP 批量导入完成：${parts.join(" · ")}（支持右上角一键撤销，同步即可写回云端）`,
        "success"
      );
    } catch (e) {
      onNotify(String(e), "error");
    } finally {
      setWorking(false);
    }
  }

  const updateRowChoice = (importId: string, patch: Partial<RowChoice>) => {
    setChoices((prev) => {
      const cur = prev[importId] ?? { action: "skip", targetItemId: null };
      const next = { ...cur, ...patch };
      // If binding to a target that already has TOTP, default plain "attach"/"skip" to safe "attach_backup"
      if (patch.targetItemId !== undefined && next.targetItemId) {
        const target = loginById.get(next.targetItemId);
        if (next.action === "skip") {
          next.action = target?.hasTotp ? "attach_backup" : "attach";
        } else if (next.action === "attach" && target?.hasTotp) {
          next.action = "attach_backup";
        }
      }
      return { ...prev, [importId]: next };
    });
  };

  const counts = useMemo(() => {
    const res = {
      exact_attach: 0,
      already_same: 0,
      conflict: 0,
      ambiguous: 0,
      unmatched: 0,
    };
    if (!preview) return res;
    for (const r of preview.rows) {
      res[r.status] += 1;
    }
    return res;
  }, [preview]);

  const plannedSummary = useMemo(() => {
    const out = { attach: 0, backup: 0, overwrite: 0, create: 0, skip: 0 };
    if (!preview) return out;
    for (const r of preview.rows) {
      const ch = choices[r.importId] ?? defaultChoiceForRow(r);
      if (ch.action === "attach" && ch.targetItemId) out.attach += 1;
      else if (ch.action === "attach_backup" && ch.targetItemId) out.backup += 1;
      else if (ch.action === "attach_overwrite" && ch.targetItemId) out.overwrite += 1;
      else if (ch.action === "create_new") out.create += 1;
      else out.skip += 1;
    }
    return out;
  }, [preview, choices]);

  const visibleRows = useMemo(() => {
    if (!preview) return [];
    if (statusFilter === "all") return preview.rows;
    return preview.rows.filter((r) => r.status === statusFilter);
  }, [preview, statusFilter]);

  const pickerResults = useMemo(() => {
    const q = pickerQuery.trim().toLowerCase();
    const list = q
      ? allLogins.filter(
          (item) =>
            item.siteDisplay.toLowerCase().includes(q) ||
            item.name.toLowerCase().includes(q) ||
            item.username.toLowerCase().includes(q)
        )
      : allLogins;
    return list.slice(0, 60);
  }, [allLogins, pickerQuery]);

  const isDisabled = busy || working;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {allLogins.length === 0 && (
        <div
          className="card"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 10,
            borderColor: "var(--border-subtle)",
            background: "var(--bg-elevated)",
            fontSize: 12.5,
            color: "var(--warning)",
            lineHeight: 1.55,
          }}
        >
          <AlertTriangle size={16} style={{ flexShrink: 0 }} />
          <span>
            当前会话还没有登录条目。建议先通过<strong>「云端同步」</strong>拉取 Bitwarden / Vaultwarden 或导入主密码库，再加载 Aegis 导出的 <span className="mono">.txt</span> 文件，系统即可自动按站点与账号名匹配补齐 2FA。
          </span>
        </div>
      )}

      {/* Input / Load Card */}
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <div style={{ fontSize: 15, fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
              <KeyRound size={16} color="var(--accent)" />
              Aegis / <span className="mono">otpauth://totp</span> 批量补齐 2FA
            </div>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.5 }}>
              支持 Aegis 导出的纯文本 <span className="mono">.txt</span>（一行一条 <span className="mono">otpauth://totp/...</span>），自动按服务名与账号匹配已有登录条目并无损补齐 TOTP。
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <button
              className="btn btn-primary btn-sm"
              onClick={() => void handleChooseFile()}
              disabled={isDisabled}
            >
              <FileText size={14} />
              选择 Aegis .txt 文件（推荐）
            </button>
            <button
              className="btn btn-sm"
              onClick={() => setShowPasteBox((v) => !v)}
              disabled={isDisabled}
            >
              <ClipboardPaste size={14} />
              {showPasteBox ? "收起粘贴框" : "直接粘贴多行文本"}
            </button>
          </div>
        </div>

        <div style={{ fontSize: 12, color: "var(--text-muted)", display: "flex", alignItems: "center", gap: 6 }}>
          <ShieldCheck size={14} color="var(--accent)" style={{ flexShrink: 0 }} />
          通过文件选择器读取时，路径直通 Rust 后端解析，完整 TOTP 密钥全程不进入前端 WebView；已有不同 2FA 绝不静默覆盖。
        </div>

        {showPasteBox && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <textarea
              className="input mono"
              rows={6}
              placeholder={"每行粘贴一条 otpauth://totp/... 链接，例如：\notpauth://totp/GitHub:alice@gmail.com?secret=XXXX&issuer=GitHub"}
              value={pasteText}
              onChange={(e) => setPasteText(e.target.value)}
              disabled={isDisabled}
            />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button
                className="btn btn-sm"
                onClick={() => {
                  setPasteText("");
                  setShowPasteBox(false);
                }}
                disabled={isDisabled}
              >
                取消
              </button>
              <button
                className="btn btn-primary btn-sm"
                onClick={() => void handleParsePaste()}
                disabled={isDisabled || !pasteText.trim()}
              >
                解析并智能匹配（解析后立即清空输入框）
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Preview & Interactive Matching Table */}
      {preview && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {/* Header summary & filter pills */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <strong style={{ fontSize: 14.5 }}>
                匹配预览 · {preview.sourceLabel}
              </strong>
              <span className="pill">共解析 {preview.parsedCount} 条</span>
              {preview.skippedDuplicates > 0 && (
                <span className="pill">文件内重复跳过 {preview.skippedDuplicates}</span>
              )}
              {preview.skippedUnsupported > 0 && (
                <span className="pill pill-amber">
                  忽略非 TOTP（如 HOTP）{preview.skippedUnsupported}
                </span>
              )}
              {preview.invalidLines > 0 && (
                <span className="pill pill-rose">无效行 {preview.invalidLines}</span>
              )}
            </div>

            <button
              className="btn btn-danger btn-sm"
              onClick={() => void handleClearPreview()}
              disabled={isDisabled}
            >
              <X size={13} />
              放弃本次批次
            </button>
          </div>

          {/* Filter subtabs */}
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              className={`btn btn-xs ${statusFilter === "all" ? "btn-primary" : ""}`}
              onClick={() => setStatusFilter("all")}
            >
              全部 ({preview.rows.length})
            </button>
            <button
              className={`btn btn-xs ${statusFilter === "exact_attach" ? "btn-primary" : ""}`}
              onClick={() => setStatusFilter("exact_attach")}
            >
              精准补齐 ({counts.exact_attach})
            </button>
            <button
              className={`btn btn-xs ${statusFilter === "ambiguous" ? "btn-primary" : ""}`}
              onClick={() => setStatusFilter("ambiguous")}
            >
              多候选 ({counts.ambiguous})
            </button>
            <button
              className={`btn btn-xs ${statusFilter === "conflict" ? "btn-primary" : ""}`}
              onClick={() => setStatusFilter("conflict")}
            >
              2FA 冲突 ({counts.conflict})
            </button>
            <button
              className={`btn btn-xs ${statusFilter === "unmatched" ? "btn-primary" : ""}`}
              onClick={() => setStatusFilter("unmatched")}
            >
              未匹配 ({counts.unmatched})
            </button>
            <button
              className={`btn btn-xs ${statusFilter === "already_same" ? "btn-primary" : ""}`}
              onClick={() => setStatusFilter("already_same")}
            >
              已有相同 ({counts.already_same})
            </button>
          </div>

          {visibleRows.length === 0 ? (
            <div style={{ padding: "24px 0", textAlign: "center", color: "var(--text-muted)", fontSize: 13 }}>
              当前筛选条件下没有条目。
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {visibleRows.map((row) => {
                const choice = choices[row.importId] ?? defaultChoiceForRow(row);
                const meta = statusMeta(row.status);
                const selectedTarget = choice.targetItemId
                  ? loginById.get(choice.targetItemId) ?? null
                  : null;
                const isAttachMode =
                  choice.action === "attach" ||
                  choice.action === "attach_backup" ||
                  choice.action === "attach_overwrite";

                return (
                  <div
                    key={row.importId}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1.2fr)",
                      gap: 14,
                      alignItems: "center",
                      padding: "12px 14px",
                      borderRadius: 10,
                      background: "var(--bg-canvas)",
                      border:
                        choice.action === "skip"
                          ? "1px solid var(--border-subtle)"
                          : "1px solid var(--selection-border)",
                    }}
                  >
                    {/* Left: Aegis TOTP info */}
                    <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                        <strong className="truncate" style={{ fontSize: 13.5 }} title={row.issuer || row.account}>
                          {row.issuer || "（无服务名）"}
                        </strong>
                        <span className={`pill ${meta.pillClass}`}>{meta.label}</span>
                        {row.inferredDomain && (
                          <span className="pill mono">{row.inferredDomain}</span>
                        )}
                      </div>
                      <div
                        className="mono truncate"
                        style={{ fontSize: 12, color: "var(--text-secondary)" }}
                        title={row.account || "（无账号名）"}
                      >
                        {row.account || "（无账号名）"} · 密钥 {row.maskedSecret}
                      </div>
                    </div>

                    {/* Right: Action & Target selector */}
                    <div style={{ display: "flex", flexDirection: "column", gap: 7, minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <select
                          className="input input-sm"
                          style={{ minWidth: 165 }}
                          value={choice.action}
                          onChange={(e) => {
                            const nextAction = e.target.value as TotpImportActionKind;
                            const needsTarget =
                              nextAction === "attach" ||
                              nextAction === "attach_backup" ||
                              nextAction === "attach_overwrite";
                            updateRowChoice(row.importId, {
                              action: nextAction,
                              targetItemId: needsTarget
                                ? choice.targetItemId ?? row.recommendedTargetId
                                : null,
                            });
                          }}
                          disabled={isDisabled}
                        >
                          <option value="attach">补齐到已有条目</option>
                          <option value="attach_backup">添加为「备用 TOTP」</option>
                          <option value="attach_overwrite">覆盖主 TOTP（旧密钥归档）</option>
                          <option value="create_new">新建独立 2FA 条目</option>
                          <option value="skip">跳过不处理</option>
                        </select>

                        {allLogins.length > 0 && (
                          <button
                            className="btn btn-xs"
                            onClick={() => {
                              setPickerRowId(row.importId);
                              setPickerQuery(row.inferredDomain ?? row.issuer ?? "");
                            }}
                            disabled={isDisabled}
                            title="从整个密码库搜索任意已有条目进行绑定"
                          >
                            <Search size={11} />
                            全库选择条目
                          </button>
                        )}
                      </div>

                      {isAttachMode && (
                        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                          {row.candidates.length > 0 ? (
                            <select
                              className="input input-sm"
                              style={{ flex: 1, minWidth: 0 }}
                              value={choice.targetItemId ?? ""}
                              onChange={(e) =>
                                updateRowChoice(row.importId, {
                                  targetItemId: e.target.value || null,
                                })
                              }
                              disabled={isDisabled}
                            >
                              <option value="">-- 请选择目标条目 --</option>
                              {row.candidates.map((c) => (
                                <option key={c.itemId} value={c.itemId}>
                                  {c.siteDisplay} · {c.username || "无用户名"} ({c.name})
                                  {c.hasTotp ? " [已有2FA]" : ""} — {c.reason}
                                </option>
                              ))}
                              {selectedTarget &&
                                !row.candidates.some((c) => c.itemId === selectedTarget.id) && (
                                  <option value={selectedTarget.id}>
                                    [已手动选择] {selectedTarget.siteDisplay} ·{" "}
                                    {selectedTarget.username || "无用户名"} ({selectedTarget.name})
                                  </option>
                                )}
                            </select>
                          ) : selectedTarget ? (
                            <div
                              className="truncate"
                              style={{
                                flex: 1,
                                fontSize: 12,
                                color: "var(--accent)",
                                display: "flex",
                                alignItems: "center",
                                gap: 5,
                              }}
                              title={`${selectedTarget.siteDisplay} · ${selectedTarget.username} (${selectedTarget.name})`}
                            >
                              <Link2 size={13} style={{ flexShrink: 0 }} />
                              {selectedTarget.siteDisplay} ·{" "}
                              {selectedTarget.username || "无用户名"} ({selectedTarget.name})
                            </div>
                          ) : (
                            <span style={{ fontSize: 12, color: "var(--warning)" }}>
                              未选定目标条目，请点击上方「全库选择条目」或改选「新建 / 跳过」
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Bottom apply bar */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
              paddingTop: 10,
              borderTop: "1px solid var(--border-subtle)",
            }}
          >
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
              本次将执行：
              <strong style={{ color: "var(--accent)" }}> 补齐 {plannedSummary.attach}</strong>
              {plannedSummary.backup > 0 && ` · 备用 2FA ${plannedSummary.backup}`}
              {plannedSummary.overwrite > 0 && ` · 归档替换 ${plannedSummary.overwrite}`}
              {plannedSummary.create > 0 && ` · 新建 ${plannedSummary.create}`}
              {` · 跳过 ${plannedSummary.skip}`}
            </div>

            <button
              className="btn btn-emerald"
              onClick={() => void handleApply()}
              disabled={
                isDisabled ||
                plannedSummary.attach +
                  plannedSummary.backup +
                  plannedSummary.overwrite +
                  plannedSummary.create ===
                  0
              }
            >
              <CheckCircle2 size={15} />
              确认批量应用（支持一键撤销）
            </button>
          </div>
        </div>
      )}

      {/* Full-Vault Target Item Picker Modal */}
      {pickerRowId && (
        <div
          className="modal-backdrop"
          onClick={() => {
            setPickerRowId(null);
            setPickerQuery("");
          }}
        >
          <div
            className="modal-panel"
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <strong style={{ fontSize: 15 }}>选择要绑定 2FA 的已有登录条目</strong>
              <button
                className="btn btn-icon"
                onClick={() => {
                  setPickerRowId(null);
                  setPickerQuery("");
                }}
              >
                <X size={14} />
              </button>
            </div>

            <input
              className="input"
              placeholder="搜索站点域名、条目名称或用户名..."
              value={pickerQuery}
              onChange={(e) => setPickerQuery(e.target.value)}
              autoFocus
            />

            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 6,
                maxHeight: 360,
                overflowY: "auto",
              }}
            >
              {pickerResults.length === 0 ? (
                <div style={{ padding: "24px 0", textAlign: "center", color: "var(--text-muted)", fontSize: 13 }}>
                  没有找到匹配的登录条目
                </div>
              ) : (
                pickerResults.map((item) => (
                  <button
                    key={item.id}
                    className="diff-list-item"
                    onClick={() => {
                      updateRowChoice(pickerRowId, {
                        targetItemId: item.id,
                        action: item.hasTotp ? "attach_backup" : "attach",
                      });
                      setPickerRowId(null);
                      setPickerQuery("");
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                      <strong className="truncate" style={{ fontSize: 13 }}>
                        {item.siteDisplay} · {item.name}
                      </strong>
                      {item.hasTotp ? (
                        <span className="pill pill-amber">已有 2FA（将加为备用）</span>
                      ) : (
                        <span className="pill pill-emerald">待补齐 2FA</span>
                      )}
                    </div>
                    <div className="mono truncate" style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 3 }}>
                      {item.username || "（无用户名）"}
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
