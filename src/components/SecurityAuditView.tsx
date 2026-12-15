import { useState } from "react";
import {
  AlertOctagon,
  CheckCircle2,
  Copy,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { MaskedItemDto, SecurityAuditDto } from "../types";
import { SecretCell, StrengthBadge } from "./SecretCell";
import { ItemRowActions } from "./ItemEditModal";

interface SecurityAuditViewProps {
  audit: SecurityAuditDto;
  onEditItem: (item: MaskedItemDto) => void;
  onDeleteItem: (item: MaskedItemDto) => Promise<void>;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  busy: boolean;
}

export function SecurityAuditView({
  audit,
  onEditItem,
  onDeleteItem,
  onNotify,
  busy,
}: SecurityAuditViewProps) {
  const [tab, setTab] = useState<"reuse" | "weak">(
    audit.reuseGroups.length > 0 ? "reuse" : "weak"
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 12,
        }}
      >
        <div className="subtabs">
          <button
            className={`subtab ${tab === "reuse" ? "active" : ""}`}
            onClick={() => setTab("reuse")}
          >
            跨站复用密码 ({audit.reuseGroups.length} 组 / {audit.reusedItemCount} 条)
          </button>
          <button
            className={`subtab ${tab === "weak" ? "active" : ""}`}
            onClick={() => setTab("weak")}
          >
            弱密码检测 ({audit.weakItems.length} 条)
          </button>
        </div>

        <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
          复用检测基于会话内随机加盐哈希；强度检测由 Rust 侧 zxcvbn 离线评估
        </span>
      </div>

      {tab === "reuse" ? (
        audit.reuseGroups.length === 0 ? (
          <div className="card empty-state">
            <CheckCircle2 size={36} color="#10b981" />
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
              未发现跨站复用密码
            </div>
            <div style={{ fontSize: 13 }}>
              不同站点与账号均使用了独立密码，安全性表现良好。
            </div>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {audit.reuseGroups.map((group) => (
              <div key={group.reuseGroupId} className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <Copy size={15} color="#f43f5e" />
                    <span className="pill pill-rose">
                      复用 {group.items.length} 次 · 涉及 {group.siteCount} 个站点
                    </span>
                    <span className="mono" style={{ fontSize: 13 }}>
                      {group.maskedPassword}
                    </span>
                    <StrengthBadge score={group.strengthScore} />
                  </div>
                  <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    #{group.reuseGroupId}
                  </span>
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {group.items.map((item) => (
                    <div key={item.id} className="audit-reuse-row">
                      <div style={{ minWidth: 0 }}>
                        <strong
                          className="truncate"
                          style={{ fontSize: 13, display: "block" }}
                          title={item.siteDisplay}
                        >
                          {item.siteDisplay}
                        </strong>
                        <div
                          className="mono truncate"
                          style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}
                          title={`${item.username || "（无用户名）"} · ${item.name}`}
                        >
                          {item.username || "（无用户名）"} · {item.name}
                        </div>
                      </div>
                      <SecretCell
                        item={item}
                        onNotify={onNotify}
                        showNotesWhenRevealed={false}
                      />
                      <div className="cluster-row-right">
                        {item.hasTotp || item.passkeyCount > 0 ? (
                          <span className="pill pill-emerald">
                            <ShieldCheck size={11} /> 已启用 2FA
                          </span>
                        ) : (
                          <span className="pill pill-rose">无 2FA 保护</span>
                        )}
                        <ItemRowActions
                          item={item}
                          onEdit={onEditItem}
                          onDelete={onDeleteItem}
                          busy={busy}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )
      ) : audit.weakItems.length === 0 ? (
        <div className="card empty-state">
          <CheckCircle2 size={36} color="#10b981" />
          <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
            未发现弱密码条目
          </div>
          <div style={{ fontSize: 13 }}>
            所有已设密码均通过 zxcvbn 强度评估（评分 ≥ 3/4）。
          </div>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {audit.weakItems.map((weak) => (
            <div key={weak.item.id} className="card audit-weak-row">
              <div style={{ display: "flex", flexDirection: "column", gap: 5, minWidth: 0 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  {weak.score <= 1 ? (
                    <AlertOctagon size={15} color="#f43f5e" style={{ flexShrink: 0 }} />
                  ) : (
                    <ShieldAlert size={15} color="#f59e0b" style={{ flexShrink: 0 }} />
                  )}
                  <strong className="truncate" style={{ fontSize: 14 }} title={weak.item.siteDisplay}>
                    {weak.item.siteDisplay}
                  </strong>
                  <StrengthBadge score={weak.score} />
                  {!weak.item.hasTotp && weak.item.passkeyCount === 0 && (
                    <span className="pill pill-rose">无 2FA · 高危</span>
                  )}
                </div>
                <div
                  className="mono truncate"
                  style={{ fontSize: 12.5, color: "var(--text-secondary)" }}
                  title={`${weak.item.username || "（无用户名）"} · ${weak.item.name}`}
                >
                  {weak.item.username || "（无用户名）"} · {weak.item.name}
                </div>
                {weak.warning && (
                  <div style={{ fontSize: 12, color: "#fda4af", lineHeight: 1.45 }}>
                    风险提示：{weak.warning}
                  </div>
                )}
                {weak.suggestions.length > 0 && (
                  <div style={{ fontSize: 12, color: "var(--text-muted)", lineHeight: 1.45 }}>
                    建议：{weak.suggestions.join("；")}
                  </div>
                )}
              </div>

              <SecretCell
                item={weak.item}
                onNotify={onNotify}
                showNotesWhenRevealed={false}
              />

              <div className="cluster-row-right">
                <ItemRowActions
                  item={weak.item}
                  onEdit={onEditItem}
                  onDelete={onDeleteItem}
                  busy={busy}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
