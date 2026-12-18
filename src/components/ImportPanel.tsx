import { useCallback, useEffect, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  FileJson,
  FileSpreadsheet,
  FileUp,
  KeyRound,
  ShieldCheck,
  Trash2,
  UploadCloud,
} from "lucide-react";
import { pickVaultFiles, previewTotpFile } from "../api";
import type {
  ImportSource,
  MaskedItemDto,
  SourceKind,
  TotpImportPreviewDto,
  VaultSnapshotDto,
} from "../types";
import { TotpBatchImportCard } from "./TotpBatchImportCard";

interface ImportPanelProps {
  sources: ImportSource[];
  allLogins: MaskedItemDto[];
  onImportPaths: (
    paths: string[],
    sourceKind: SourceKind | null,
    isPrimary: boolean
  ) => Promise<void>;
  onRemoveSource: (sourceId: string) => Promise<void>;
  onSnapshotUpdate: (next: VaultSnapshotDto) => void;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  busy: boolean;
}

export function ImportPanel({
  sources,
  allLogins,
  onImportPaths,
  onRemoveSource,
  onSnapshotUpdate,
  onNotify,
  busy,
}: ImportPanelProps) {
  const [subTab, setSubTab] = useState<"vault" | "totp">("vault");
  const [dragging, setDragging] = useState(false);
  const [formatOverride, setFormatOverride] = useState<string>("auto");
  const [droppedTotpPreview, setDroppedTotpPreview] =
    useState<TotpImportPreviewDto | null>(null);

  const resolvedKind: SourceKind | null =
    formatOverride === "auto" ? null : (formatOverride as SourceKind);

  const consumeDroppedPreview = useCallback(() => {
    setDroppedTotpPreview(null);
  }, []);

  // Use Tauri v2 native window drag-and-drop so ONLY file paths reach JS (never file contents)
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let active = true;

    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!active) return;
        const payload = event.payload;
        if (payload.type === "over" || payload.type === "enter") {
          setDragging(true);
        } else if (payload.type === "leave") {
          setDragging(false);
        } else if (payload.type === "drop") {
          setDragging(false);
          if (payload.paths && payload.paths.length > 0) {
            const firstLower = payload.paths[0].toLowerCase();
            if (
              payload.paths.length === 1 &&
              (firstLower.endsWith(".txt") || firstLower.endsWith(".uri"))
            ) {
              setSubTab("totp");
              void previewTotpFile(payload.paths[0])
                .then((res) => {
                  setDroppedTotpPreview(res);
                  onNotify(
                    `已解析 ${res.parsedCount} 条 TOTP（来自 ${res.sourceLabel}），请核对匹配结果后确认应用`,
                    "success"
                  );
                })
                .catch((e) => onNotify(String(e), "error"));
              return;
            }
            const isPrimary = sources.length === 0 && payload.paths.length === 1;
            void onImportPaths(payload.paths, resolvedKind, isPrimary);
          }
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {
        // Non-Tauri browser preview fallback
      });

    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [onImportPaths, onNotify, resolvedKind, sources.length]);

  async function handleChooseFiles(isPrimary: boolean) {
    const paths = await pickVaultFiles(!isPrimary);
    if (paths.length > 0) {
      await onImportPaths(paths, resolvedKind, isPrimary);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div>
        <div className="subtabs">
          <button
            className={`subtab ${subTab === "vault" ? "active" : ""}`}
            onClick={() => setSubTab("vault")}
          >
            密码库文件导入 ({sources.length})
          </button>
          <button
            className={`subtab ${subTab === "totp" ? "active" : ""}`}
            onClick={() => setSubTab("totp")}
            style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
          >
            <KeyRound size={13} />
            Aegis / otpauth:// 批量补齐 2FA
          </button>
        </div>
      </div>

      {subTab === "totp" ? (
        <TotpBatchImportCard
          allLogins={allLogins}
          externalPreview={droppedTotpPreview}
          onExternalPreviewConsumed={consumeDroppedPreview}
          onSnapshotUpdate={onSnapshotUpdate}
          onNotify={onNotify}
          busy={busy}
        />
      ) : (
        <>
          <div className={`dropzone ${dragging ? "dragging" : ""}`}>
            <UploadCloud size={42} color={dragging ? "var(--accent)" : "var(--text-secondary)"} />
            <div style={{ fontSize: 16, fontWeight: 600 }}>
              拖拽密码库导出文件（或 Aegis .txt）到此处，或点击下方按钮选择
            </div>
            <div style={{ fontSize: 13, color: "var(--text-secondary)", maxWidth: 600, lineHeight: 1.6 }}>
              支持 <strong>Bitwarden 未加密 .json</strong>、<strong>Apple 密码 .csv</strong>、
              <strong>1Password .csv / .1pux</strong> 以及 <strong>Aegis otpauth:// .txt</strong>。
              通过 Tauri 原生路径直传 Rust 解析，明文密码与 2FA 密钥全程不进入 WebView。
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 6, flexWrap: "wrap", justifyContent: "center" }}>
              <button
                className="btn btn-primary"
                onClick={() => handleChooseFiles(true)}
                disabled={busy}
              >
                <FileJson size={15} />
                导入主密码库（优先保留）
              </button>
              <button
                className="btn"
                onClick={() => handleChooseFiles(false)}
                disabled={busy}
              >
                <FileSpreadsheet size={15} />
                叠加导入外部导出文件（可多选）
              </button>

              <select
                className="input"
                value={formatOverride}
                onChange={(e) => setFormatOverride(e.target.value)}
                aria-label="格式识别方式"
              >
                <option value="auto">格式：自动识别（推荐）</option>
                <option value="bitwarden_json">强制按 Bitwarden JSON 解析</option>
                <option value="apple_csv">强制按 Apple 密码 CSV 解析</option>
                <option value="one_password_csv">强制按 1Password CSV 解析</option>
                <option value="one_password_1_pux">强制按 1Password .1pux 解析</option>
              </select>
            </div>
          </div>

          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
              <div style={{ fontSize: 14.5, fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
                <FileUp size={16} color="var(--accent)" />
                已导入数据源列表（{sources.length}）
              </div>
              <span style={{ fontSize: 12, color: "var(--text-muted)", display: "flex", alignItems: "center", gap: 5 }}>
                <ShieldCheck size={14} color="var(--accent)" style={{ flexShrink: 0 }} />
                所有导入文件仅在本地只读解析，绝不修改原文件
              </span>
            </div>

            {sources.length === 0 ? (
              <div style={{ padding: "24px 0", textAlign: "center", color: "var(--text-muted)", fontSize: 13 }}>
                暂无已导入文件。建议先导入 Bitwarden 主库（或通过「云端同步」拉取），再叠加导入外部导出或 Aegis 2FA 列表。
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {sources.map((src) => (
                  <div
                    key={src.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "12px 14px",
                      borderRadius: 10,
                      background: "var(--bg-canvas)",
                      border: "1px solid var(--border-subtle)",
                      gap: 12,
                    }}
                  >
                    <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                        {src.isPrimary ? (
                          <span className="pill pill-primary">主密码库</span>
                        ) : (
                          <span className="pill">外部来源</span>
                        )}
                        <span className="truncate" style={{ fontSize: 13.5, fontWeight: 600 }} title={src.label}>
                          {src.label}
                        </span>
                      </div>
                      <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        登录条目 <strong>{src.loginCount}</strong> 条 · 非登录条目原样保留{" "}
                        <strong>{src.nonLoginCount}</strong> 条
                      </div>
                    </div>

                    <button
                      className="btn btn-danger btn-sm"
                      onClick={() => onRemoveSource(src.id)}
                      disabled={busy}
                    >
                      <Trash2 size={13} />
                      移除
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
