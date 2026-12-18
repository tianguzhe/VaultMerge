import { useState } from "react";
import {
  AlertOctagon,
  CheckCircle2,
  Copy,
  Flame,
  GlobeLock,
  KeyRound,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import type { MaskedItemDto, SecurityAuditDto } from "../types";
import { SecretCell, StrengthBadge } from "./SecretCell";
import { ItemRowActions } from "./ItemEditModal";

type WatchtowerTab = "breach" | "reuse" | "weak" | "missing2fa" | "http";

interface SecurityAuditViewProps {
  audit: SecurityAuditDto;
  totalLoginItems: number;
  scanningBreaches: boolean;
  onScanBreaches: () => Promise<void>;
  onUpgradeToHttps: (item: MaskedItemDto) => Promise<void>;
  onUpgradeAllToHttps: () => Promise<void>;
  onEditItem: (item: MaskedItemDto) => void;
  onDeleteItem: (item: MaskedItemDto) => Promise<void>;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  busy: boolean;
}

function getScoreMeta(score: number, totalLoginItems: number) {
  if (totalLoginItems === 0) {
    return {
      tier: "good",
      label: "等待加载密码库",
      desc: "导入本地密码库或直连 Bitwarden / Vaultwarden 后，Watchtower 将实时评估密码健康度。",
    };
  }
  if (score >= 88) {
    return {
      tier: "excellent",
      label: "安全状态优秀",
      desc: "密码库整体防护很强，建议定期执行 HIBP 泄露排查并逐步开启 Passkey / 2FA。",
    };
  }
  if (score >= 70) {
    return {
      tier: "good",
      label: "安全状态良好",
      desc: "存在少量复用、弱密码或未升级 HTTPS 条目，可按下方卡片逐项加固。",
    };
  }
  if (score >= 50) {
    return {
      tier: "warn",
      label: "建议尽快加固",
      desc: "检测到多项安全风险，优先处理已泄露密码、跨站复用密码及无 2FA 高危账号。",
    };
  }
  return {
    tier: "danger",
    label: "高危预警",
    desc: "密码库存在严重暴露面（泄露/弱密/大量复用），请立即优先修改高危账号密码。",
  };
}

export function SecurityAuditView({
  audit,
  totalLoginItems,
  scanningBreaches,
  onScanBreaches,
  onUpgradeToHttps,
  onUpgradeAllToHttps,
  onEditItem,
  onDeleteItem,
  onNotify,
  busy,
}: SecurityAuditViewProps) {
  const [tab, setTab] = useState<WatchtowerTab>(() => {
    if (audit.breachedItems.length > 0) return "breach";
    if (audit.reuseGroups.length > 0) return "reuse";
    if (audit.weakItems.length > 0) return "weak";
    if (audit.missing2faItems.length > 0) return "missing2fa";
    if (audit.unsecuredItems.length > 0) return "http";
    return "breach";
  });

  const scoreMeta = getScoreMeta(audit.securityScore, totalLoginItems);
  const passkeyReadyCount = audit.missing2faItems.filter(
    (m) => m.supportsPasskey
  ).length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Watchtower Score Overview Banner */}
      <div className="card watchtower-banner">
        <div className="watchtower-score-box">
          <div className={`watchtower-score-ring ${scoreMeta.tier}`}>
            <svg viewBox="0 0 84 84" aria-hidden="true" fill="none" stroke="white" strokeWidth="8">
              <circle cx="42" cy="42" r="37" opacity=".3"/>
              {totalLoginItems > 0 && audit.securityScore > 0 &&
                <circle cx="42" cy="42" r="37" pathLength="100" strokeDasharray={`${audit.securityScore} 100`} strokeLinecap="round"/>}
            </svg>
            <span style={{ fontSize: 24, fontWeight: 700, lineHeight: 1 }}>
              {totalLoginItems === 0 ? "—" : audit.securityScore}
            </span>
            <span style={{ fontSize: 10, opacity: 0.85, marginTop: 2 }}>
              / 100
            </span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 5, minWidth: 0 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span style={{ fontSize: 16, fontWeight: 700 }}>
                Watchtower 安全健康分 · {scoreMeta.label}
              </span>
              {audit.no2faHighRiskCount > 0 && (
                <span className="pill pill-rose">
                  无 2FA 高危 {audit.no2faHighRiskCount} 条
                </span>
              )}
            </div>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.5 }}>
              {scoreMeta.desc}
            </div>
          </div>
        </div>

        <button
          className="btn btn-primary btn-sm"
          onClick={() => {
            setTab("breach");
            void onScanBreaches();
          }}
          disabled={busy || totalLoginItems === 0}
          title="采用 HIBP k-Anonymity 匿名协议，仅发送 SHA-1 前 5 位并开启 Add-Padding"
        >
          <Radar size={14} />
          {scanningBreaches
            ? "正在匿名检测..."
            : audit.breachCheckedAt
            ? "重新扫描泄露密码"
            : "一键扫描泄露密码 (HIBP)"}
        </button>
      </div>

      {/* Watchtower 5-Dimension Interactive Category Tiles */}
      <div className="watchtower-tiles">
        <button
          className={`watchtower-tile ${tab === "breach" ? "active" : ""}`}
          onClick={() => setTab("breach")}
        >
          <div className="watchtower-tile-top">
            <span>泄露密码</span>
            <Flame
              size={15}
              color={audit.breachedItems.length > 0 ? "var(--danger)" : "var(--text-secondary)"}
            />
          </div>
          <div
            className="watchtower-tile-count"
            style={{
              color:
                audit.breachedItems.length > 0
                  ? "var(--danger)"
                  : audit.breachCheckedAt
                  ? "var(--accent)"
                  : "var(--text-primary)",
            }}
          >
            {audit.breachCheckedAt ? audit.breachedItems.length : "未检"}
          </div>
          <div className="watchtower-tile-sub">
            {audit.breachCheckedAt
              ? audit.uncheckedPasswordCount > 0
                ? `有 ${audit.uncheckedPasswordCount} 条新密码待重新检测`
                : `已校验 ${audit.checkedUniquePasswords} 个唯一密码`
              : "HIBP k-Anonymity 匿名检测"}
          </div>
        </button>

        <button
          className={`watchtower-tile ${tab === "reuse" ? "active" : ""}`}
          onClick={() => setTab("reuse")}
        >
          <div className="watchtower-tile-top">
            <span>复用密码</span>
            <Copy
              size={15}
              color={audit.reuseGroups.length > 0 ? "var(--warning)" : "var(--accent)"}
            />
          </div>
          <div
            className="watchtower-tile-count"
            style={{
              color:
                audit.reusedItemCount > 0 ? "var(--warning)" : "var(--accent)",
            }}
          >
            {audit.reusedItemCount}
          </div>
          <div className="watchtower-tile-sub">
            共 {audit.reuseGroups.length} 组跨站复用
          </div>
        </button>

        <button
          className={`watchtower-tile ${tab === "weak" ? "active" : ""}`}
          onClick={() => setTab("weak")}
        >
          <div className="watchtower-tile-top">
            <span>弱密码</span>
            <ShieldAlert
              size={15}
              color={audit.weakItems.length > 0 ? "var(--warning)" : "var(--accent)"}
            />
          </div>
          <div
            className="watchtower-tile-count"
            style={{
              color:
                audit.weakItems.length > 0 ? "var(--warning)" : "var(--accent)",
            }}
          >
            {audit.weakItems.length}
          </div>
          <div className="watchtower-tile-sub">zxcvbn 离线熵值 ≤ 2/4</div>
        </button>

        <button
          className={`watchtower-tile ${tab === "missing2fa" ? "active" : ""}`}
          onClick={() => setTab("missing2fa")}
        >
          <div className="watchtower-tile-top">
            <span>可开 2FA / Passkey</span>
            <KeyRound
              size={15}
              color="var(--accent)"
            />
          </div>
          <div
            className="watchtower-tile-count"
            style={{
              color:
                "var(--accent)",
            }}
          >
            {audit.missing2faItems.length}
          </div>
          <div className="watchtower-tile-sub">
            {passkeyReadyCount > 0
              ? `其中 ${passkeyReadyCount} 个支持 Passkey`
              : "主流网站二步验证覆盖"}
          </div>
        </button>

        <button
          className={`watchtower-tile ${tab === "http" ? "active" : ""}`}
          onClick={() => setTab("http")}
        >
          <div className="watchtower-tile-top">
            <span>不安全 HTTP</span>
            <Unlock
              size={15}
              color={audit.unsecuredItems.length > 0 ? "var(--warning)" : "var(--accent)"}
            />
          </div>
          <div
            className="watchtower-tile-count"
            style={{
              color:
                audit.unsecuredItems.length > 0 ? "var(--warning)" : "var(--accent)",
            }}
          >
            {audit.unsecuredItems.length}
          </div>
          <div className="watchtower-tile-sub">
            支持一键升级为 HTTPS
          </div>
        </button>
      </div>

      {/* Tab 1: Breached Passwords (HIBP) */}
      {tab === "breach" && (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div
            className="card"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 14,
              flexWrap: "wrap",
              borderColor: "var(--selection-border)",
              background: "var(--selection)",
            }}
          >
            <div style={{ display: "flex", alignItems: "flex-start", gap: 10, minWidth: 0, flex: 1 }}>
              <Lock size={16} color="var(--accent)" style={{ flexShrink: 0, marginTop: 2 }} />
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.6 }}>
                <strong style={{ color: "var(--accent)" }}>
                  与 1Password Watchtower 同款的 HIBP k-Anonymity 零知识匿名协议：
                </strong>
                Rust 后端仅向 <span className="mono">api.pwnedpasswords.com</span> 发送密码 SHA-1 的<strong>前 5 位前缀</strong>并开启{" "}
                <span className="mono">Add-Padding</span> 混淆，剩余 35 位后缀在本地内存中比对，明文与完整哈希绝不离开本机。
              </div>
            </div>
            {audit.breachCheckedAt && (
              <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                已校验 {audit.checkedUniquePasswords} 个唯一密码 ·{" "}
                {audit.breachCheckedAt.slice(0, 19).replace("T", " ")}
              </span>
            )}
          </div>

          {audit.breachCheckedAt && audit.uncheckedPasswordCount > 0 && (
            <div
              className="card"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
                flexWrap: "wrap",
                borderColor: "var(--border-subtle)",
                background: "var(--bg-elevated)",
              }}
            >
              <div style={{ fontSize: 12.5, color: "var(--warning)", lineHeight: 1.55 }}>
                检测到有 <strong>{audit.uncheckedPasswordCount}</strong> 条新增或刚修改过的密码尚未经过 HIBP 泄露校验，建议重新扫描以获得最新结果。
              </div>
              <button
                className="btn btn-sm"
                onClick={onScanBreaches}
                disabled={busy || totalLoginItems === 0}
              >
                <Radar size={13} />
                {scanningBreaches ? "正在匿名检测..." : "重新扫描"}
              </button>
            </div>
          )}

          {!audit.breachCheckedAt ? (
            <div className="card empty-state">
              <Radar size={38} color="var(--accent)" />
              <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
                尚未执行数据泄露检测
              </div>
              <div style={{ fontSize: 13, maxWidth: 500, lineHeight: 1.6 }}>
                离线状态下绝不自动发起任何外网请求。点击下方按钮即可在数秒内匿名排查密码库中哪些密码曾出现在公开数据泄露库中。
              </div>
              <button
                className="btn btn-primary"
                onClick={onScanBreaches}
                disabled={busy || totalLoginItems === 0}
              >
                <Radar size={15} />
                {scanningBreaches ? "正在匿名检测中..." : "立即检测泄露密码"}
              </button>
            </div>
          ) : audit.breachedItems.length === 0 ? (
            <div className="card empty-state">
              <CheckCircle2 size={38} color="var(--accent)" />
              <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
                恭喜！未检测到任何已泄露密码
              </div>
              <div style={{ fontSize: 13 }}>
                已对 {audit.checkedUniquePasswords} 个唯一密码完成 HIBP 匿名比对，均未命中已知数据泄露记录。
              </div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {audit.breachedItems.map((entry) => (
                <div
                  key={entry.item.id}
                  className="card audit-weak-row"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div style={{ display: "flex", flexDirection: "column", gap: 5, minWidth: 0 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <Flame size={15} color="var(--danger)" style={{ flexShrink: 0 }} />
                      <strong
                        className="truncate"
                        style={{ fontSize: 14 }}
                        title={entry.item.siteDisplay}
                      >
                        {entry.item.siteDisplay}
                      </strong>
                      <span className="pill pill-rose">
                        公开库已泄露 {entry.breachCount.toLocaleString()} 次
                      </span>
                      {entry.item.hasTotp || entry.item.passkeyCount > 0 ? (
                        <span className="pill pill-emerald">
                          <ShieldCheck size={11} /> 已启用 2FA
                        </span>
                      ) : (
                        <span className="pill pill-rose">无 2FA · 极高危</span>
                      )}
                    </div>
                    <div
                      className="mono truncate"
                      style={{ fontSize: 12.5, color: "var(--text-secondary)" }}
                      title={`${entry.item.username || "（无用户名）"} · ${entry.item.name}`}
                    >
                      {entry.item.username || "（无用户名）"} · {entry.item.name}
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      建议点击右侧编辑按钮 → 使用「随机强密」生成全新密码并更新至该网站。
                    </div>
                  </div>

                  <SecretCell
                    item={entry.item}
                    onNotify={onNotify}
                    showNotesWhenRevealed={false}
                  />

                  <div className="cluster-row-right">
                    <ItemRowActions
                      item={entry.item}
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
      )}

      {/* Tab 2: Reused Passwords */}
      {tab === "reuse" &&
        (audit.reuseGroups.length === 0 ? (
          <div className="card empty-state">
            <CheckCircle2 size={36} color="var(--accent)" />
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
              未发现跨站复用密码
            </div>
            <div style={{ fontSize: 13 }}>
              不同站点与账号均使用了独立密码，撞库风险极低。
            </div>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {audit.reuseGroups.map((group) => (
              <div key={group.reuseGroupId} className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <Copy size={15} color="var(--warning)" />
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
        ))}

      {/* Tab 3: Weak Passwords */}
      {tab === "weak" &&
        (audit.weakItems.length === 0 ? (
          <div className="card empty-state">
            <CheckCircle2 size={36} color="var(--accent)" />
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
                      <AlertOctagon size={15} color="var(--warning)" style={{ flexShrink: 0 }} />
                    ) : (
                      <ShieldAlert size={15} color="var(--warning)" style={{ flexShrink: 0 }} />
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
                    <div style={{ fontSize: 12, color: "var(--warning)", lineHeight: 1.45 }}>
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
        ))}

      {/* Tab 4: Inactive 2FA / Passkey-Ready Sites */}
      {tab === "missing2fa" &&
        (audit.missing2faItems.length === 0 ? (
          <div className="card empty-state">
            <CheckCircle2 size={36} color="var(--accent)" />
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
              已知支持 2FA 的常用网站均已开启保护
            </div>
            <div style={{ fontSize: 13 }}>
              内置覆盖约 100 个国内外主流平台（GitHub、Apple、Google、AWS、Cloudflare、微信/阿里云等），均未发现裸奔账号。
            </div>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div
              className="card"
              style={{
                fontSize: 12.5,
                color: "var(--text-secondary)",
                lineHeight: 1.6,
                borderColor: "var(--selection-border)",
                background: "var(--selection)",
              }}
            >
              以下账号所在站点官方支持<strong>二次验证 (TOTP / 2FA)</strong>或<strong>无密码通行密钥 (Passkey)</strong>，但当前条目尚未保存任何 2FA 密钥或 Passkey。前往对应网站安全设置开启后，可把 TOTP 密钥填回条目中。
            </div>

            {audit.missing2faItems.map((entry) => (
              <div key={entry.item.id} className="card audit-weak-row">
                <div style={{ display: "flex", flexDirection: "column", gap: 5, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <KeyRound size={15} color="var(--accent)" style={{ flexShrink: 0 }} />
                    <strong className="truncate" style={{ fontSize: 14 }} title={entry.item.siteDisplay}>
                      {entry.item.siteDisplay}
                    </strong>
                    {entry.supportsPasskey && (
                      <span className="pill pill-emerald">支持 Passkey</span>
                    )}
                    {entry.supports2fa && (
                      <span className="pill pill-primary">支持 TOTP / 2FA</span>
                    )}
                    <StrengthBadge score={entry.item.strengthScore} />
                  </div>
                  <div
                    className="mono truncate"
                    style={{ fontSize: 12.5, color: "var(--text-secondary)" }}
                    title={`${entry.item.username || "（无用户名）"} · ${entry.item.name}`}
                  >
                    {entry.item.username || "（无用户名）"} · {entry.item.name}
                  </div>
                </div>

                <SecretCell
                  item={entry.item}
                  onNotify={onNotify}
                  showNotesWhenRevealed={false}
                />

                <div className="cluster-row-right">
                  <ItemRowActions
                    item={entry.item}
                    onEdit={onEditItem}
                    onDelete={onDeleteItem}
                    busy={busy}
                  />
                </div>
              </div>
            ))}
          </div>
        ))}

      {/* Tab 5: Unsecured HTTP Websites */}
      {tab === "http" &&
        (audit.unsecuredItems.length === 0 ? (
          <div className="card empty-state">
            <CheckCircle2 size={36} color="var(--accent)" />
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
              未发现公网明文 HTTP 登录网址
            </div>
            <div style={{ fontSize: 13 }}>
              所有公网网址均已使用 HTTPS（已自动忽略 localhost 及局域网内网 IP）。
            </div>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div
              className="card"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 14,
                flexWrap: "wrap",
                fontSize: 12.5,
                color: "var(--text-secondary)",
                lineHeight: 1.6,
                borderColor: "var(--border-subtle)",
                background: "var(--bg-elevated)",
              }}
            >
              <div style={{ flex: 1, minWidth: 240 }}>
                以下条目保存了公网明文 <span className="mono">http://</span> 登录地址（已自动排除 <span className="mono">localhost</span>、局域网 <span className="mono">192.168.x.x / 10.x.x.x</span> 与 Tailscale/CGNAT）。升级时会自动移除冗余 <span className="mono">:80</span> 端口并对已有 HTTPS 地址去重，支持一键撤销。
              </div>
              {audit.unsecuredItems.length >= 2 && (
                <button
                  className="btn btn-emerald btn-sm"
                  onClick={() => void onUpgradeAllToHttps()}
                  disabled={busy}
                >
                  <GlobeLock size={13} />
                  全部一键升级 HTTPS ({audit.unsecuredItems.length})
                </button>
              )}
            </div>

            {audit.unsecuredItems.map((entry) => (
              <div key={entry.item.id} className="card audit-http-row">
                <div style={{ display: "flex", flexDirection: "column", gap: 5, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <Unlock size={15} color="var(--warning)" style={{ flexShrink: 0 }} />
                    <strong className="truncate" style={{ fontSize: 14 }} title={entry.item.siteDisplay}>
                      {entry.item.siteDisplay}
                    </strong>
                    <span className="pill pill-amber">
                      {entry.httpUris.length} 条 HTTP 地址
                    </span>
                  </div>
                  <div
                    className="mono truncate"
                    style={{ fontSize: 12.5, color: "var(--text-secondary)" }}
                    title={`${entry.item.username || "（无用户名）"} · ${entry.item.name}`}
                  >
                    {entry.item.username || "（无用户名）"} · {entry.item.name}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                    {entry.httpUris.map((uri) => (
                      <div
                        key={uri}
                        className="mono truncate"
                        style={{ fontSize: 11.5, color: "var(--warning)" }}
                        title={uri}
                      >
                        {uri}
                      </div>
                    ))}
                  </div>
                </div>

                <button
                  className="btn btn-emerald btn-sm"
                  onClick={() => void onUpgradeToHttps(entry.item)}
                  disabled={busy}
                  title="将该条目所有公网 http:// 地址升级为 https://"
                >
                  <GlobeLock size={13} />
                  一键改 HTTPS
                </button>

                <div className="cluster-row-right">
                  <ItemRowActions
                    item={entry.item}
                    onEdit={onEditItem}
                    onDelete={onDeleteItem}
                    busy={busy}
                  />
                </div>
              </div>
            ))}
          </div>
        ))}
    </div>
  );
}
