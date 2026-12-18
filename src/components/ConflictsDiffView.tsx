import { formatRevision } from "../recentItems";
import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  CopyCheck,
  Folder,
  KeyRound,
  Layers,
  ShieldCheck,
  Sparkles,
  Split,
  StickyNote,
} from "lucide-react";
import type {
  ConflictGroupDto,
  ConflictMergeSelection,
  ExactDuplicateGroupDto,
  MaskedItemDto,
} from "../types";
import { SecretCell, StrengthBadge } from "./SecretCell";
import { ItemRowActions } from "./ItemEditModal";

interface ConflictsDiffViewProps {
  exactDuplicateGroups: ExactDuplicateGroupDto[];
  autoMergeableRedundantCount: number;
  conflictGroups: ConflictGroupDto[];
  manualMergeGroup: ConflictGroupDto | null;
  onCancelManualMerge: () => void;
  onAutoMergeAll: () => Promise<void>;
  onAutoMergeGroup: (groupId: string) => Promise<void>;
  onResolveWithSelection: (
    groupId: string,
    selection: ConflictMergeSelection
  ) => Promise<void>;
  onResolveKeepAll: (groupId: string) => Promise<void>;
  onEditItem: (item: MaskedItemDto) => void;
  onDeleteItem: (item: MaskedItemDto) => Promise<void>;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  busy: boolean;
}

function pickSmartDefaults(items: MaskedItemDto[]): ConflictMergeSelection {
  const first = items[0];

  // Base item: never an organization item when a personal one exists (the backend rejects it:
  // sync skips org items, so merged data would not reach the server). Then prefer primary
  // vault items with Passkey / username.
  const personal = items.filter((i) => !i.isOrganizationItem);
  const baseCandidates = personal.length > 0 ? personal : items;
  const base =
    baseCandidates.find((i) => i.isFromPrimary && i.passkeyCount > 0) ??
    baseCandidates.find((i) => i.isFromPrimary && i.username.trim().length > 0) ??
    baseCandidates.find((i) => i.isFromPrimary) ??
    baseCandidates[0];

  // Name: prefer primary with non-empty name
  const nameItem =
    items.find((i) => i.isFromPrimary && i.name.trim().length > 0) ??
    items.find((i) => i.name.trim().length > 0) ??
    first;

  // Username: ALWAYS prefer non-empty username (and prefer email if present)
  const usernameItem =
    items.find((i) => i.username.includes("@")) ??
    items.find((i) => i.username.trim().length > 0) ??
    first;

  // Password: prefer newest revisionDate among items that have a non-empty password
  const withPass = items.filter((i) => i.hasPassword);
  const passwordItem =
    withPass.length > 0
      ? [...withPass].sort((a, b) =>
          (b.revisionDate ?? "").localeCompare(a.revisionDate ?? "")
        )[0]
      : first;

  // TOTP: first item that has TOTP
  const totpItem = items.find((i) => i.hasTotp) ?? null;

  return {
    includedItemIds: items.map((i) => i.id),
    baseItemId: base.id,
    nameFromId: nameItem.id,
    usernameFromId: usernameItem.id,
    passwordFromId: passwordItem.id,
    totpFromId: totpItem ? totpItem.id : null,
    mergeMetadata: true,
  };
}

export function ConflictsDiffView({
  exactDuplicateGroups,
  autoMergeableRedundantCount,
  conflictGroups,
  manualMergeGroup,
  onCancelManualMerge,
  onAutoMergeAll,
  onAutoMergeGroup,
  onResolveWithSelection,
  onResolveKeepAll,
  onEditItem,
  onDeleteItem,
  onNotify,
  busy,
}: ConflictsDiffViewProps) {
  const allConflictGroups = manualMergeGroup
    ? [manualMergeGroup, ...conflictGroups]
    : conflictGroups;

  const [mode, setMode] = useState<"conflicts" | "duplicates">(
    allConflictGroups.length > 0 ? "conflicts" : "duplicates"
  );
  const [selectedConflictId, setSelectedConflictId] = useState<string | null>(
    allConflictGroups[0]?.groupId ?? null
  );
  const [selection, setSelection] = useState<ConflictMergeSelection | null>(
    null
  );

  useEffect(() => {
    if (manualMergeGroup) {
      setMode("conflicts");
      setSelectedConflictId(manualMergeGroup.groupId);
    }
  }, [manualMergeGroup]);

  useEffect(() => {
    if (
      allConflictGroups.length > 0 &&
      !allConflictGroups.some((g) => g.groupId === selectedConflictId)
    ) {
      setSelectedConflictId(allConflictGroups[0].groupId);
    } else if (allConflictGroups.length === 0) {
      setSelectedConflictId(null);
    }
  }, [allConflictGroups, selectedConflictId]);

  const activeConflict =
    allConflictGroups.find((g) => g.groupId === selectedConflictId) ??
    allConflictGroups[0] ??
    null;

  // Initialize smart field-level defaults whenever the active conflict group changes
  useEffect(() => {
    if (activeConflict && activeConflict.items.length >= 2) {
      setSelection(pickSmartDefaults(activeConflict.items));
    } else {
      setSelection(null);
    }
  }, [activeConflict?.groupId, activeConflict?.items.length]);

  const versionIndexLabel = (id: string | null) => {
    if (!activeConflict || !id) return "自动";
    const idx = activeConflict.items.findIndex((i) => i.id === id);
    return idx >= 0 ? `版本 ${idx + 1}` : "自动";
  };

  function computeFinalPreview(
    allItems: MaskedItemDto[],
    sel: ConflictMergeSelection | null
  ) {
    if (!sel || allItems.length === 0) return null;
    const items = allItems.filter((i) => sel.includedItemIds.includes(i.id));
    if (items.length === 0) return null;
    const byId = (id: string | null) =>
      items.find((i) => i.id === id) ?? items[0];

    const nameSrc = byId(sel.nameFromId);
    const userSrc = byId(sel.usernameFromId);
    const passSrc = byId(sel.passwordFromId);
    const totpSrc = sel.totpFromId ? items.find((i) => i.id === sel.totpFromId) : null;

    const finalName = nameSrc.name.trim() || "未命名条目";
    const rawUser = userSrc.username.trim();
    const finalUsername =
      rawUser ||
      (sel.mergeMetadata
        ? items.find((i) => i.username.trim())?.username.trim() ?? ""
        : "");
    const finalPasswordItem = passSrc.hasPassword
      ? passSrc
      : sel.mergeMetadata
      ? items.find((i) => i.hasPassword) ?? passSrc
      : passSrc;

    const uniquePasskeyMap = new Map<string, MaskedItemDto["passkeys"][number]>();
    const passkeySourceItems = sel.mergeMetadata ? items : [byId(sel.baseItemId)];
    for (const it of passkeySourceItems) {
      for (const pk of it.passkeys) {
        if (!uniquePasskeyMap.has(pk.credentialFingerprint)) {
          uniquePasskeyMap.set(pk.credentialFingerprint, pk);
        }
      }
    }
    const finalPasskeys =
      uniquePasskeyMap.size > 0
        ? uniquePasskeyMap.size
        : sel.mergeMetadata
        ? items.reduce((sum, i) => sum + i.passkeyCount, 0)
        : byId(sel.baseItemId).passkeyCount;

    const itemsWithPasskeys = items.filter((i) => i.passkeyCount > 0).length;
    const allDistinctPasskeyFps = new Set(
      items.flatMap((i) => i.passkeys.map((p) => p.credentialFingerprint))
    );
    const passkeyCompareState: "none" | "identical" | "different" =
      itemsWithPasskeys < 2
        ? "none"
        : allDistinctPasskeyFps.size === 1
        ? "identical"
        : "different";

    const finalTotp = Boolean(
      totpSrc?.hasTotp || (sel.mergeMetadata && items.some((i) => i.hasTotp))
    );

    const finalUris = sel.mergeMetadata
      ? Array.from(new Set(items.flatMap((i) => i.uris)))
      : byId(sel.baseItemId).uris;

    const finalNotesCount = sel.mergeMetadata
      ? items.filter((i) => i.hasNotes).length
      : byId(sel.baseItemId).hasNotes
      ? 1
      : 0;

    const altUsernames = sel.mergeMetadata
      ? Array.from(
          new Set(
            items
              .map((i) => i.username.trim())
              .filter(
                (u) =>
                  u.length > 0 &&
                  u.toLowerCase() !== finalUsername.toLowerCase()
              )
          )
        )
      : [];

    const nonEmptyPwdFps = new Set(
      items
        .map((i) => i.passwordFingerprint)
        .filter((fp): fp is string => Boolean(fp))
    );
    const distinctPasswordCount = nonEmptyPwdFps.size;
    const hasEmptyPasswordItem = items.some((i) => !i.hasPassword);
    const passwordsDiffer = distinctPasswordCount >= 2;

    const otherPasswordsCount = sel.mergeMetadata
      ? items.filter(
          (i) =>
            i.id !== finalPasswordItem.id &&
            i.hasPassword &&
            i.passwordFingerprint !== finalPasswordItem.passwordFingerprint
        ).length
      : 0;

    const lostPasskeyCount = sel.mergeMetadata
      ? 0
      : items
          .filter((i) => i.id !== sel.baseItemId)
          .reduce((sum, i) => sum + i.passkeyCount, 0);

    const missingUserWarning =
      !finalUsername && items.some((i) => i.username.trim().length > 0);
    const missingPassWarning =
      !finalPasswordItem.hasPassword && items.some((i) => i.hasPassword);

    return {
      finalName,
      finalUsername,
      finalPasswordMasked: finalPasswordItem.maskedPassword,
      finalPasswordScore: finalPasswordItem.strengthScore,
      finalPasskeys,
      passkeyCompareState,
      distinctPasskeyCount: allDistinctPasskeyFps.size,
      finalTotp,
      finalUris,
      finalNotesCount,
      altUsernames,
      otherPasswordsCount,
      distinctPasswordCount,
      hasEmptyPasswordItem,
      passwordsDiffer,
      lostPasskeyCount,
      missingUserWarning,
      missingPassWarning,
    };
  }

  const finalPreview = activeConflict
    ? computeFinalPreview(activeConflict.items, selection)
    : null;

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
            className={`subtab ${mode === "conflicts" ? "active" : ""}`}
            onClick={() => setMode("conflicts")}
          >
            待裁决冲突 / 双登录名 ({allConflictGroups.length})
          </button>
          <button
            className={`subtab ${mode === "duplicates" ? "active" : ""}`}
            onClick={() => setMode("duplicates")}
          >
            完全重复项 ({exactDuplicateGroups.length})
          </button>
        </div>

        {mode === "duplicates" && autoMergeableRedundantCount > 0 && (
          <button
            className="btn btn-emerald"
            onClick={onAutoMergeAll}
            disabled={busy}
          >
            <CopyCheck size={15} />
            一键无损合并全部（清理 {autoMergeableRedundantCount} 条冗余）
          </button>
        )}

        {mode === "conflicts" && selection && (
          <label
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 8,
              fontSize: 12.5,
              color: "var(--text-secondary)",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={selection.mergeMetadata}
              onChange={(e) =>
                setSelection((prev) =>
                  prev ? { ...prev, mergeMetadata: e.target.checked } : prev
                )
              }
            />
            无损保留全部 Passkey、URL、备注、自定义字段，并将未选中的旧密码归档进历史记录
          </label>
        )}
      </div>

      {mode === "duplicates" ? (
        exactDuplicateGroups.length === 0 ? (
          <div className="card empty-state">
            <CheckCircle2 size={36} color="var(--accent)" />
            <div
              style={{
                fontSize: 15,
                fontWeight: 600,
                color: "var(--text-primary)",
              }}
            >
              没有发现完全重复的条目
            </div>
            <div style={{ fontSize: 13 }}>
              「同站 + 同号 + 同密码」且 2FA 无冲突的重复条目已全部清理完毕。
            </div>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {exactDuplicateGroups.map((group) => (
              <div
                key={group.groupId}
                className="card"
                style={{ display: "flex", flexDirection: "column", gap: 12 }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 10,
                      flexWrap: "wrap",
                    }}
                  >
                    <span className="pill pill-emerald">
                      {group.items.length} 条完全重复
                    </span>
                    <strong style={{ fontSize: 14.5 }}>
                      {group.siteDisplay}
                    </strong>
                    <span
                      className="mono"
                      style={{ fontSize: 13, color: "var(--text-secondary)" }}
                    >
                      {group.username}
                    </span>
                  </div>
                  <button
                    className="btn btn-emerald btn-sm"
                    onClick={() => onAutoMergeGroup(group.groupId)}
                    disabled={busy}
                  >
                    <CopyCheck size={13} />
                    合并此组
                  </button>
                </div>

                <div className="diff-cards-grid">
                  {group.items.map((item) => (
                    <ItemCompareCard
                      key={item.id}
                      item={item}
                      isRecommended={item.id === group.recommendedWinnerId}
                      onEditItem={onEditItem}
                      onDeleteItem={onDeleteItem}
                      onNotify={onNotify}
                      busy={busy}
                    />
                  ))}
                </div>
              </div>
            ))}
          </div>
        )
      ) : allConflictGroups.length === 0 ? (
        <div className="card empty-state">
          <CheckCircle2 size={36} color="var(--accent)" />
          <div
            style={{
              fontSize: 15,
              fontWeight: 600,
              color: "var(--text-primary)",
            }}
          >
            当前没有待确认的冲突组
          </div>
          <div style={{ fontSize: 13 }}>
            所有同站条目已完成人工裁决或无冲突。也可以去「站点聚合」手动勾选任意多条进行合并。
          </div>
        </div>
      ) : (
        <div className="diff-layout">
          {/* Left list of conflict groups */}
          <div className="diff-list">
            {allConflictGroups.map((group) => (
              <button
                key={group.groupId}
                className={`diff-list-item ${
                  activeConflict?.groupId === group.groupId ? "active" : ""
                }`}
                onClick={() => setSelectedConflictId(group.groupId)}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    marginBottom: 4,
                  }}
                >
                  <strong
                    style={{
                      fontSize: 13.5,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {group.siteDisplay}
                  </strong>
                  <span
                    className={`pill ${
                      group.conflictKind === "username_alias"
                        ? "pill-primary"
                        : "pill-amber"
                    }`}
                  >
                    {group.conflictKind === "username_alias"
                      ? "双登录名/缺账号"
                      : `${group.items.length} 版本`}
                  </span>
                </div>
                <div
                  className="mono"
                  style={{
                    fontSize: 12,
                    color: "var(--text-secondary)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {group.username}
                </div>
              </button>
            ))}
          </div>

          {/* Right N-way field-by-field interactive merge */}
          {activeConflict && selection && (
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div
                className="card"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 12,
                  flexWrap: "wrap",
                }}
              >
                <div>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      flexWrap: "wrap",
                    }}
                  >
                    <AlertTriangle
                      size={16}
                      color={
                        activeConflict.conflictKind === "username_alias"
                          ? "var(--accent)"
                          : "var(--warning)"
                      }
                    />
                    <strong style={{ fontSize: 15 }}>
                      {activeConflict.siteDisplay}
                    </strong>
                    <span
                      className={`pill ${
                        activeConflict.conflictKind === "username_alias"
                          ? "pill-primary"
                          : "pill-amber"
                      }`}
                    >
                      {activeConflict.conflictKind === "username_alias"
                        ? "支持自由混搭：例如旧条目的用户名 + 新条目的最新密码"
                        : "同站同号 · 密码或 2FA 差异"}
                    </span>
                  </div>
                  <div
                    style={{
                      fontSize: 12,
                      color: "var(--text-muted)",
                      marginTop: 4,
                    }}
                  >
                    点击下方卡片中各字段旁的按钮自由挑选「名称 / 登录名 / 密码 / 2FA」，在底部核对最终数据后再确认合并。
                  </div>
                </div>

                <div style={{ display: "flex", gap: 8, flexShrink: 0 }}>
                  <button
                    className="btn btn-sm"
                    onClick={() =>
                      setSelection(pickSmartDefaults(activeConflict.items))
                    }
                    disabled={busy}
                    title="按「非空用户名 + 最新密码」自动预选"
                  >
                    <Sparkles size={13} />
                    智能预选
                  </button>
                  <button
                    className="btn btn-sm"
                    onClick={() =>
                      activeConflict.groupId === "manual"
                        ? onCancelManualMerge()
                        : onResolveKeepAll(activeConflict.groupId)
                    }
                    disabled={busy}
                  >
                    <Split size={13} />
                    {activeConflict.groupId === "manual"
                      ? "取消本次手动合并"
                      : "全部保留（不同账号）"}
                  </button>
                </div>
              </div>

              <div className="diff-cards-grid">
                {activeConflict.items.map((item, idx) => {
                  const included = selection.includedItemIds.includes(item.id);
                  return (
                    <ItemCompareCard
                      key={item.id}
                      item={item}
                      versionLabel={`版本 ${idx + 1}`}
                      selection={selection}
                      included={included}
                      onToggleIncluded={() =>
                        setSelection((prev) => {
                          if (!prev) return prev;
                          const nextIncluded = prev.includedItemIds.includes(item.id)
                            ? prev.includedItemIds.filter((id) => id !== item.id)
                            : [...prev.includedItemIds, item.id];
                          const remaining = activeConflict.items.filter((it) =>
                            nextIncluded.includes(it.id)
                          );
                          if (remaining.length === 0) {
                            return { ...prev, includedItemIds: nextIncluded };
                          }
                          const fallback = remaining[0].id;
                          return {
                            ...prev,
                            includedItemIds: nextIncluded,
                            baseItemId: nextIncluded.includes(prev.baseItemId)
                              ? prev.baseItemId
                              : fallback,
                            nameFromId: nextIncluded.includes(prev.nameFromId)
                              ? prev.nameFromId
                              : fallback,
                            usernameFromId: nextIncluded.includes(prev.usernameFromId)
                              ? prev.usernameFromId
                              : remaining.find((r) => r.username.trim())?.id ?? fallback,
                            passwordFromId: nextIncluded.includes(prev.passwordFromId)
                              ? prev.passwordFromId
                              : remaining.find((r) => r.hasPassword)?.id ?? fallback,
                            totpFromId:
                              prev.totpFromId && nextIncluded.includes(prev.totpFromId)
                                ? prev.totpFromId
                                : remaining.find((r) => r.hasTotp)?.id ?? null,
                          };
                        })
                      }
                      onSelectField={(field) =>
                        setSelection((prev) => {
                          if (!prev) return prev;
                          const nextInc = prev.includedItemIds.includes(item.id)
                            ? prev.includedItemIds
                            : [...prev.includedItemIds, item.id];
                          if (field === "name")
                            return { ...prev, includedItemIds: nextInc, nameFromId: item.id };
                          if (field === "username")
                            return { ...prev, includedItemIds: nextInc, usernameFromId: item.id };
                          if (field === "password")
                            return { ...prev, includedItemIds: nextInc, passwordFromId: item.id };
                          if (field === "totp")
                            return { ...prev, includedItemIds: nextInc, totpFromId: item.id };
                          return prev;
                        })
                      }
                      onEditItem={onEditItem}
                      onDeleteItem={onDeleteItem}
                      onNotify={onNotify}
                      busy={busy}
                      footer={
                        <button
                          className="btn btn-sm"
                          style={{ width: "100%", marginTop: 4 }}
                          onClick={() =>
                            setSelection((prev) => {
                              const nextInc = prev?.includedItemIds.includes(item.id)
                                ? prev.includedItemIds
                                : [...(prev?.includedItemIds ?? []), item.id];
                              return {
                                includedItemIds: nextInc,
                                baseItemId: item.id,
                                nameFromId: item.id,
                                usernameFromId: item.id,
                                passwordFromId: item.id,
                                totpFromId: item.hasTotp
                                  ? item.id
                                  : prev?.totpFromId ?? null,
                                mergeMetadata: prev?.mergeMetadata ?? true,
                              };
                            })
                          }
                          disabled={busy || !included}
                        >
                          整卡套用版本 {idx + 1} 的字段
                        </button>
                      }
                    />
                  );
                })}
              </div>

              {/* Final Merged Data Confirmation Card */}
              {finalPreview && (
                <div
                  className="card"
                  style={{
                    borderColor:
                      finalPreview.lostPasskeyCount > 0 ||
                      finalPreview.missingUserWarning ||
                      finalPreview.missingPassWarning
                        ? "var(--warning)"
                        : "var(--action)",
                    background: "var(--selection)",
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
                    }}
                  >
                    <div
                      style={{
                        fontSize: 14,
                        fontWeight: 600,
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                        color: finalPreview.passwordsDiffer ? "var(--warning)" : "var(--accent)",
                      }}
                    >
                      {finalPreview.passwordsDiffer ? (
                        <AlertTriangle size={16} color="var(--warning)" />
                      ) : (
                        <CheckCircle2 size={16} />
                      )}
                      最终合并数据预览（确认无误后提交）
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      {finalPreview.passwordsDiffer ? (
                        <span className="pill pill-amber">
                          密码不一致（共 {finalPreview.distinctPasswordCount} 个不同密码）
                        </span>
                      ) : finalPreview.distinctPasswordCount === 1 &&
                        !finalPreview.hasEmptyPasswordItem ? (
                        <span className="pill pill-emerald">密码完全一致</span>
                      ) : null}
                      <StrengthBadge score={finalPreview.finalPasswordScore} />
                    </div>
                  </div>

                  {finalPreview.passwordsDiffer && (
                    <div
                      style={{
                        padding: "10px 12px",
                        borderRadius: 8,
                        background: "var(--bg-elevated)",
                        border: "1px solid var(--warning)",
                        color: "var(--warning)",
                        fontSize: 12.5,
                        lineHeight: 1.55,
                        display: "flex",
                        alignItems: "flex-start",
                        gap: 8,
                      }}
                    >
                      <AlertTriangle
                        size={16}
                        color="var(--warning)"
                        style={{ flexShrink: 0, marginTop: 2 }}
                      />
                      <div>
                        <strong>密码不一致提醒：</strong>
                        本次勾选参与合并的条目包含{" "}
                        <strong>{finalPreview.distinctPasswordCount} 个不同的密码</strong>
                        （当前已选{" "}
                        <span className="mono">
                          {versionIndexLabel(selection.passwordFromId)}
                        </span>{" "}
                        作为最终密码）。请先点击卡片上的 👁 核对确认哪一个是最新的密码；未选中的旧密码会自动归档至历史记录。
                      </div>
                    </div>
                  )}

                  {finalPreview.passkeyCompareState === "identical" && (
                    <div
                      style={{
                        padding: "9px 12px",
                        borderRadius: 8,
                        background: "var(--selection)",
                        border: "1px solid var(--action)",
                        color: "var(--accent)",
                        fontSize: 12.5,
                        lineHeight: 1.55,
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                      }}
                    >
                      <KeyRound size={15} color="var(--accent)" style={{ flexShrink: 0 }} />
                      <div>
                        <strong>Passkey 完全相同：</strong>
                        多条记录保存的是同一把通行密钥（同一凭证 ID），合并后将自动去重为 <strong>1 个 Passkey</strong>。
                      </div>
                    </div>
                  )}

                  {finalPreview.passkeyCompareState === "different" && (
                    <div
                      style={{
                        padding: "9px 12px",
                        borderRadius: 8,
                        background: "var(--selection)",
                        border: "1px solid var(--action)",
                        color: "var(--accent)",
                        fontSize: 12.5,
                        lineHeight: 1.55,
                        display: "flex",
                        alignItems: "flex-start",
                        gap: 8,
                      }}
                    >
                      <KeyRound size={15} color="var(--accent)" style={{ flexShrink: 0, marginTop: 2 }} />
                      <div>
                        <strong>检测到 {finalPreview.distinctPasskeyCount} 把不同的 Passkey：</strong>
                        各条目的 Passkey 凭证 ID 不同（请核对上方卡片的 <span className="mono">rpId</span> 与创建时间）。合并默认全部保留；如果其中一把已过时，可在合并后点击条目编辑按钮单独删除旧 Passkey。
                      </div>
                    </div>
                  )}

                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fit, minmax(230px, 1fr))",
                      gap: 10,
                      fontSize: 12.5,
                    }}
                  >
                    <div className="secret-box" style={{ display: "flex", flexDirection: "column", justifyContent: "center", gap: 3 }}>
                      <div className="field-label">
                        最终名称 · {versionIndexLabel(selection.nameFromId)}
                      </div>
                      <strong className="truncate" style={{ fontSize: 13.5 }} title={finalPreview.finalName}>
                        {finalPreview.finalName}
                      </strong>
                    </div>

                    <div className="secret-box" style={{ display: "flex", flexDirection: "column", justifyContent: "center", gap: 3 }}>
                      <div className="field-label">
                        最终登录名 · {versionIndexLabel(selection.usernameFromId)}
                      </div>
                      <span
                        className="mono truncate"
                        style={{
                          fontSize: 13,
                          color: finalPreview.finalUsername
                            ? "var(--accent)"
                            : "var(--warning)",
                        }}
                        title={finalPreview.finalUsername || "（无用户名）"}
                      >
                        {finalPreview.finalUsername || "（无用户名）"}
                      </span>
                    </div>

                    <div className="secret-box" style={{ display: "flex", flexDirection: "column", justifyContent: "center", gap: 3 }}>
                      <div className="field-label">
                        最终密码 · {versionIndexLabel(selection.passwordFromId)}
                      </div>
                      <span className="mono truncate" style={{ fontSize: 13 }} title={finalPreview.finalPasswordMasked}>
                        {finalPreview.finalPasswordMasked}
                      </span>
                    </div>

                    <div className="secret-box" style={{ display: "flex", flexDirection: "column", justifyContent: "center", gap: 4 }}>
                      <div className="field-label">无损附加资产</div>
                      <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                        <span className="pill pill-emerald">
                          Passkey ×{finalPreview.finalPasskeys}
                        </span>
                        <span className="pill">
                          TOTP: {finalPreview.finalTotp ? "保留" : "无"}
                        </span>
                        <span className="pill">
                          网址 ×{finalPreview.finalUris.length}
                        </span>
                        {finalPreview.finalNotesCount > 0 && (
                          <span className="pill">
                            合并 {finalPreview.finalNotesCount} 份备注
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  {(finalPreview.altUsernames.length > 0 ||
                    finalPreview.otherPasswordsCount > 0) && (
                    <div
                      style={{
                        fontSize: 12,
                        color: "var(--text-secondary)",
                        display: "flex",
                        gap: 14,
                        flexWrap: "wrap",
                      }}
                    >
                      {finalPreview.altUsernames.length > 0 && (
                        <span>
                          • 自定义字段「备用登录名」将保留：
                          <strong className="mono" style={{ color: "var(--accent)" }}>
                            {" "}
                            {finalPreview.altUsernames.join("、")}
                          </strong>
                        </span>
                      )}
                      {finalPreview.otherPasswordsCount > 0 && (
                        <span>
                          • 其余{" "}
                          <strong>{finalPreview.otherPasswordsCount}</strong>{" "}
                          条旧密码将自动归档至历史记录（可找回）
                        </span>
                      )}
                    </div>
                  )}

                  {(finalPreview.lostPasskeyCount > 0 ||
                    finalPreview.missingUserWarning ||
                    finalPreview.missingPassWarning) && (
                    <div
                      style={{
                        fontSize: 12.5,
                        color: "var(--warning)",
                        fontWeight: 600,
                      }}
                    >
                      ⚠️ 警示：
                      {finalPreview.lostPasskeyCount > 0 &&
                        ` 将丢弃 ${finalPreview.lostPasskeyCount} 个 Passkey；`}
                      {finalPreview.missingUserWarning &&
                        " 最终登录名为空，但其它版本包含登录名；"}
                      {finalPreview.missingPassWarning &&
                        " 最终密码为空，但其它版本包含密码；"}
                    </div>
                  )}

                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                      paddingTop: 4,
                      flexWrap: "wrap",
                    }}
                  >
                    <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      本次将合并已勾选的 <strong>{selection.includedItemIds.length}</strong> 条
                      {activeConflict.items.length > selection.includedItemIds.length
                        ? `（其余 ${
                            activeConflict.items.length -
                            selection.includedItemIds.length
                          } 条未勾选，保持独立不动）`
                        : ""}
                    </span>
                    <button
                      className="btn btn-primary"
                      onClick={() =>
                        onResolveWithSelection(
                          activeConflict.groupId,
                          selection
                        )
                      }
                      disabled={busy || selection.includedItemIds.length < 2}
                    >
                      <Check size={15} />
                      确认按以上最终数据合并（{selection.includedItemIds.length} 合 1）
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function ItemCompareCard({
  item,
  versionLabel,
  isRecommended = false,
  selection,
  included = true,
  onToggleIncluded,
  onSelectField,
  onEditItem,
  onDeleteItem,
  onNotify,
  busy,
  footer,
}: {
  item: MaskedItemDto;
  versionLabel?: string;
  isRecommended?: boolean;
  selection?: ConflictMergeSelection;
  included?: boolean;
  onToggleIncluded?: () => void;
  onSelectField?: (field: "name" | "username" | "password" | "totp") => void;
  onEditItem: (item: MaskedItemDto) => void;
  onDeleteItem: (item: MaskedItemDto) => Promise<void>;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  busy: boolean;
  footer?: React.ReactNode;
}) {
  const isNamePicked = included && selection?.nameFromId === item.id;
  const isUserPicked = included && selection?.usernameFromId === item.id;
  const isPassPicked = included && selection?.passwordFromId === item.id;
  const isTotpPicked = included && selection?.totpFromId === item.id;

  return (
    <div
      className={`diff-card ${isRecommended ? "recommended" : ""}`}
      style={included ? undefined : { opacity: 0.48 }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 6,
          flexWrap: "wrap",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 6,
            flexWrap: "wrap",
          }}
        >
          {onToggleIncluded && (
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 5,
                fontSize: 12,
                color: included ? "var(--accent)" : "var(--text-muted)",
                cursor: "pointer",
                marginRight: 2,
              }}
            >
              <input
                type="checkbox"
                checked={included}
                onChange={onToggleIncluded}
              />
              {included ? "参与合并" : "保持独立"}
            </label>
          )}
          {versionLabel && <span className="pill">{versionLabel}</span>}
          {item.isFromPrimary && (
            <span className="pill pill-primary">主库</span>
          )}
          {isRecommended && <span className="pill pill-emerald">推荐保留</span>}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <StrengthBadge score={item.strengthScore} />
          <ItemRowActions
            item={item}
            onEdit={onEditItem}
            onDelete={onDeleteItem}
            busy={busy}
          />
        </div>
      </div>

      {/* Name */}
      <div className="field-row">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <span className="field-label">条目名称</span>
          {onSelectField && (
            <button
              type="button"
              className={`btn btn-xs ${isNamePicked ? "btn-emerald" : ""}`}
              onClick={() => onSelectField("name")}
            >
              {isNamePicked ? "✓ 已选此名称" : "用此名称"}
            </button>
          )}
        </div>
        <strong className="truncate" style={{ fontSize: 13.5 }} title={item.name}>
          {item.name}
        </strong>
        <span className="truncate" style={{ fontSize: 11.5, color: "var(--text-muted)" }} title={item.sourceLabel}>
          {item.sourceLabel}
        </span>
      </div>

      {/* Username */}
      <div className="field-row">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <span className="field-label">登录名 / 邮箱</span>
          {onSelectField && (
            <button
              type="button"
              className={`btn btn-xs ${isUserPicked ? "btn-emerald" : ""}`}
              onClick={() => onSelectField("username")}
            >
              {isUserPicked ? "✓ 已选此登录名" : "用此登录名"}
            </button>
          )}
        </div>
        <span
          className="mono truncate"
          style={{
            fontSize: 12.5,
            color: item.username ? "var(--accent)" : "var(--text-muted)",
          }}
          title={item.username || "（无用户名）"}
        >
          {item.username || "（无用户名）"}
        </span>
      </div>

      {/* Password */}
      <div className="field-row">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <span className="field-label">密码（按需临时查看）</span>
          {onSelectField && (
            <button
              type="button"
              className={`btn btn-xs ${isPassPicked ? "btn-emerald" : ""}`}
              onClick={() => onSelectField("password")}
            >
              {isPassPicked ? "✓ 已选此密码" : "用此密码"}
            </button>
          )}
        </div>
        <SecretCell item={item} onNotify={onNotify} />
      </div>

      {/* Badges + TOTP pick */}
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
        {item.passkeyCount > 0 && (
          <span className="pill pill-emerald">
            <KeyRound size={11} /> Passkey ×{item.passkeyCount}
          </span>
        )}
        {item.hasTotp &&
          (onSelectField ? (
            <button
              type="button"
              className={`btn btn-xs ${isTotpPicked ? "btn-emerald" : ""}`}
              onClick={() => onSelectField("totp")}
            >
              <ShieldCheck size={11} />
              {isTotpPicked ? "✓ 已选此 2FA" : "用此 2FA"}
            </button>
          ) : (
            <span className="pill pill-emerald">
              <ShieldCheck size={11} /> 含 TOTP 2FA
            </span>
          ))}
        {item.hasNotes && (
          <span className="pill">
            <StickyNote size={11} /> 备注 ({item.notesLength}字)
          </span>
        )}
        {item.folderName && (
          <span className="pill">
            <Folder size={11} /> {item.folderName}
          </span>
        )}
        {item.customFieldCount > 0 && (
          <span className="pill">
            <Layers size={11} /> 自定义字段 ×{item.customFieldCount}
          </span>
        )}
      </div>

      {item.passkeys.length > 0 && (
        <div className="field-row">
          <span className="field-label">Passkey 详情 ({item.passkeys.length})</span>
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {item.passkeys.map((pk) => (
              <div
                key={pk.credentialFingerprint}
                style={{
                  padding: "6px 8px",
                  borderRadius: 6,
                  background: "var(--selection)",
                  border: "1px solid var(--selection-border)",
                  fontSize: 11.5,
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                  <span className="mono truncate" style={{ color: "var(--accent)", fontWeight: 600 }} title={pk.rpId ?? ""}>
                    {pk.rpId || pk.rpName || "未知 rpId"}
                  </span>
                  <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)", flexShrink: 0 }}>
                    ID {pk.credentialIdShort}
                  </span>
                </div>
                <div className="mono truncate" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  {pk.userName || "（无 Passkey 用户名）"}
                  {pk.creationDate
                    ? ` · ${pk.creationDate.slice(0, 16).replace("T", " ")}`
                    : ""}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {item.uris.length > 0 && (
        <div className="field-row">
          <span className="field-label">关联网址 ({item.uris.length})</span>
          <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
            {item.uris.slice(0, 3).map((u, i) => (
              <span
                key={i}
                className="mono"
                style={{
                  fontSize: 11.5,
                  color: "var(--text-secondary)",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={u}
              >
                {u}
              </span>
            ))}
            {item.uris.length > 3 && (
              <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                +{item.uris.length - 3} 个更多 URI
              </span>
            )}
          </div>
        </div>
      )}

      {item.revisionDate && (
        <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
          修改时间：
          <span className="mono">
            {formatRevision(item.revisionDate)}
          </span>
        </div>
      )}

      {footer && (
        <div style={{ marginTop: "auto", paddingTop: 6 }}>{footer}</div>
      )}
    </div>
  );
}
