import { TimelinePeriod } from "./TimelinePeriod";
import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, List, Users, Pin, Pencil, Search, SlidersHorizontal, Star, X } from "lucide-react";
import type { ExactDuplicateGroupDto, MaskedItemDto, BatchOrganizeEdit, SecurityAuditDto } from "../types";
import type { DateField } from "../recentItems";
import { copyItemSecret } from "../api";
import { SmartGroups } from "./SmartGroups";
import { inPeriod, type Period, pinFirst, type VaultPreferences, auditTags, accountKey, shortcuts, browse, dayLabel, facets, type Filters } from "../vaultBrowser";
import { OrganizeDialog } from "./OrganizeDialog";
import { AccountDirectory } from "./AccountDirectory";
import { SecretCell } from "./SecretCell";
import "./VaultBrowser.css";

const modes = {
  revisionDate: ["最近修改", "修改时间"],
  creationDate: ["最近新增", "创建时间"],
  passwordRevisionDate: ["最近改密", "改密时间"],
};
const clock = new Intl.DateTimeFormat("zh-CN", { timeStyle: "medium", hour12: false });
const batch = 100;

interface Props {
  items: MaskedItemDto[];
  preferences: VaultPreferences;
  onPreferences: (next: VaultPreferences) => void;
  audit: SecurityAuditDto;
  duplicates: ExactDuplicateGroupDto[];
  onOrganize: (edits: BatchOrganizeEdit[]) => Promise<void>;
  onEdit: (item: MaskedItemDto) => void;
  onNotify: (msg: string, kind?: "info" | "success" | "error") => void;
  onImport: () => void;
  onSync: () => void;
  busy: boolean;
}

export function VaultBrowser({ items, preferences, onPreferences, audit, duplicates, onOrganize, onEdit, onNotify, onImport, onSync, busy }: Props) {
  const [help, setHelp] = useState(false);
  const [compact, setCompact] = useState(() => {
    try { return localStorage.getItem("vaultmerge.density") === "compact"; }
    catch { return false; }
  });
  const duplicateIds = useMemo(() => new Set(duplicates.flatMap(group => group.items.map(i => i.id))), [duplicates]);
  const { pins, groups } = preferences;
  const pinned = useMemo(() => new Set(pins), [pins]);
  const [showGroups, setShowGroups] = useState(false);
  const [selecting, setSelecting] = useState(false);
  const [selection, setSelection] = useState<Set<string>>(new Set());
  const [review, setReview] = useState(false);
  const tags = useMemo(() => auditTags(audit), [audit]);
  const [tag, setTag] = useState<keyof typeof tags | "">("");
  const [period, setPeriod] = useState<Period>("all");
  const [field, setField] = useState<DateField>("revisionDate");
  const [query, setQuery] = useState("");
  const [directory, setDirectory] = useState(false);
  const [directoryQuery, setDirectoryQuery] = useState("");
  const [account, setAccount] = useState("");
  const [favorites, setFavorites] = useState(false);
  const [filters, setFilters] = useState<Filters>({});
  const [expanded, setExpanded] = useState(false);
  const [limit, setLimit] = useState(batch);
  const [today, setToday] = useState(() => new Date());
  const search = useRef<HTMLInputElement>(null);
  const container = useRef<HTMLElement>(null);
  const scoped = useMemo(() => {
    const key = accountKey(account);
    return items.filter(item => (!key || accountKey(item.username) === key) && (!tag || tags[tag].has(item.id)));
  }, [items, account, tag, tags]);
  const matches = useMemo(() => directory ? [] : browse(scoped, field, query, favorites, filters,
    { duplicates: duplicateIds, weak: tags["弱密码"] }),
    [directory, scoped, field, query, favorites, filters, duplicateIds, tags, today]);
  const sorted = useMemo(() => inPeriod(matches, period, today), [matches, period, today]);
  const rows = useMemo(() => pinFirst(sorted, pins), [sorted, pins]);
  const selected = useMemo(() => rows.filter(({ item }) => selection.has(item.id)).map(row => row.item),
    [rows, selection]);
  function endSelection() {
    setReview(false);
    setSelecting(false);
    setSelection(new Set());
  }
  const known = sorted.findIndex(row => !row.revision);
  const count = known < 0 ? rows.length : known;
  const filterCount = Object.keys(filters).length;
  const dateName = modes[field][1];

  useEffect(() => {
    const midnight = new Date();
    midnight.setHours(24, 0, 0, 0);
    const timer = setTimeout(() => setToday(new Date()), midnight.getTime() - Date.now() + 100);
    return () => clearTimeout(timer);
  }, [today]);

  function restart() {
    setSelection(new Set());
    setLimit(batch);
    container.current?.closest(".content-scroll")?.scrollTo(0, 0);
  }

  function changeView(showDirectory: boolean) {
    endSelection();
    container.current?.closest(".content-scroll")?.scrollTo(0, 0);
    setDirectory(showDirectory);
  }

  function clear() {
    restart();
    setPeriod("all");
    setTag("");
    setFavorites(false);
    setQuery("");
    setFilters({});
    search.current?.focus();
  }

  async function copyUsername(item: MaskedItemDto) {
    if (busy || !item.username.trim()) return;
    try {
      const seconds = await copyItemSecret(item.id, "username");
      onNotify(`已复制用户名，${seconds} 秒后校验清空剪贴板`, "success");
    } catch (error) {
      onNotify(`复制失败：${String(error)}`, "error");
    }
  }

  function focusRow(index: number) {
    if (index < 0) {
      search.current?.focus();
      return;
    }
    if (busy || index >= rows.length) return;
    const focus = () => {
      const root = container.current;
      const row = root?.querySelectorAll<HTMLButtonElement>(".vault-identity")[index];
      if (!row || !root) return;
      row.focus({ preventScroll: true });
      row.scrollIntoView({ block: "nearest" });
      const bottom = root.querySelector(".vault-bar")!.getBoundingClientRect().bottom;
      const top = row.getBoundingClientRect().top;
      if (top < bottom) root.closest(".content-scroll")?.scrollBy(0, top - bottom - 12);
    };
    if (index < limit) focus();
    else {
      setLimit(limit + batch);
      requestAnimationFrame(focus);
    }
  }

  if (!items.length) return (
    <div className="card empty-state">
      <strong>密码库里还没有登录条目</strong>
      <div className="vault-tools">
        <button className="btn btn-primary" onClick={onImport}>导入文件</button>
        <button className="btn" onClick={onSync}>连接服务器</button>
      </div>
    </div>
  );

  if (directory) return (
    <section ref={container} className="vault directory">
      <AccountDirectory items={items} query={directoryQuery} onQuery={setDirectoryQuery}
        onBack={() => changeView(false)}
        onSelect={username => {
          clear();
          setExpanded(false);
          setAccount(username);
          changeView(false);
        }} />
    </section>
  );

  let previousDay = "";
  return (
    <section ref={container} className={compact ? "vault compact" : "vault"}>
      <div className="sticky-toolbar vault-bar">
        {account && <div className="vault-tools account-scope">
          <button className="btn btn-sm" onClick={() => changeView(true)}><ArrowLeft size={14} />账号索引</button>
          <strong className="truncate" title={account}>{account}</strong>
          <span>{scoped.length} 条{tag ? "匹配" : "关联"}记录</span>
          <button className="btn btn-sm" onClick={() => { clear(); setAccount(""); setDirectoryQuery(""); }}>
            <X size={14} />查看全库
          </button>
        </div>}
        <div className="vault-tools">
          <div className="vault-search">
            <Search size={15} />
            <input id="vault-search" autoFocus ref={search} className="input" value={query}
              title="↓ 浏览结果，↑ 返回搜索，Enter 编辑，⌘/Ctrl + C 复制当前行的用户名" aria-label="搜索密码库" autoComplete="off" placeholder="搜索账号、域名，或输入 has:totp"
              onChange={e => { restart(); setQuery(e.target.value); }}
              onKeyDown={e => {
                if (e.nativeEvent.isComposing || e.altKey || e.metaKey || e.ctrlKey || e.shiftKey) return;
                if (e.key === "Escape") { restart(); setQuery(""); }
                if (e.key === "ArrowDown" && rows.length) { e.preventDefault(); focusRow(0); }
              }} />
            {query ? <button className="btn btn-icon" aria-label="清空搜索"
              onClick={() => { restart(); setQuery(""); search.current?.focus(); }}><X size={14} /></button>
              : <kbd>{navigator.platform.includes("Mac") ? "⌘ K" : "Ctrl K"}</kbd>}
          </div>
          <button className="btn btn-icon" title="搜索语法" aria-expanded={help}
            onClick={() => { setHelp(!help); setExpanded(false); setShowGroups(false); }}>?</button>
          <button className="btn btn-icon" title={compact ? "恢复标准列表" : "紧凑列表"} aria-pressed={compact}
            onClick={() => {
              setCompact(!compact);
              try { localStorage.setItem("vaultmerge.density", compact ? "standard" : "compact"); }
              catch { /* This setting still works for the current view. */ }
            }}><List size={15} /></button>
          {!account && <button className="btn btn-sm" onClick={() => changeView(true)}>
            <Users size={14} />账号索引
          </button>}
          <button className="btn btn-sm" aria-pressed={favorites}
            onClick={() => { restart(); setFavorites(!favorites); }}>
            <Star size={14} fill={favorites ? "currentColor" : "none"} />收藏
          </button>
          <button className="btn btn-sm" aria-expanded={expanded}
            onClick={() => { setHelp(false); setShowGroups(false); setExpanded(!expanded); }}>
            <SlidersHorizontal size={14} />筛选{filterCount ? " · " + filterCount : ""}
          </button>
        </div>
        {help && <div className="query-help">
          <div>点击插入条件，空格组合，前缀 − 排除。时间按最近 N 天计算。</div>
          <div className="vault-tools">
            {["email:gmail.com", 'folder:"工作 账号"', "has:totp", "-has:totp", "has:passkey",
              "is:favorite", "is:duplicate", "is:weak", "modified:7d", "created:30d", "changed:7d"].map(term =>
              <button className="btn btn-xs mono" key={term} onClick={() => {
                restart(); setQuery([query.trim(), term].filter(Boolean).join(" ")); search.current?.focus();
              }}>{term}</button>)}
          </div>
          <div>modified 为条目修改，created 为新增，changed 为改密。email 匹配完整邮箱或邮箱域名。</div>
        </div>}
        {showGroups && <SmartGroups groups={groups}
          current={{ query, account, favorites, filters, tag, field, period }}
          onChange={next => onPreferences({ ...preferences, groups: next })}
          onApply={group => {
            restart();
            setAccount(group.account);
            setQuery(group.query);
            setFavorites(group.favorites);
            setFilters(group.filters);
            setTag(group.tag);
            setField(group.field);
            setPeriod(group.period);
            setShowGroups(false);
            search.current?.focus();
            onNotify(`已应用分组「${group.name}」`);
          }} />}
        {expanded && <div className="vault-tools vault-filters">
          <div className="vault-tools vault-shortcuts">
            {shortcuts.map(preset => {
              const entries = Object.entries(preset.filters);
              const active = entries.length === filterCount &&
                entries.every(([key, value]) => filters[key as keyof Filters] === value);
              return <button key={preset.label} className="btn btn-xs" aria-pressed={active}
                onClick={() => { restart(); setFilters(active ? {} : preset.filters); }}>
                {preset.label}
              </button>;
            })}
          </div>
          <div className="vault-tools vault-shortcuts">
            <span>审计标签</span>
            {(Object.keys(tags) as (keyof typeof tags)[]).map(key =>
              <button className="btn btn-xs" key={key} aria-pressed={tag === key}
                title={key === "已知泄露" ? "仅包含已检测出的泄露记录，未检测的条目不计入" : undefined}
                onClick={() => { restart(); setTag(tag === key ? "" : key); }}>
                {key} · {tags[key].size}
              </button>
            )}
          </div>
          {(Object.keys(facets) as (keyof Filters)[]).map(key =>
            <select key={key} aria-label={facets[key]} className="input input-sm"
              value={String(filters[key] ?? "")} onChange={e => {
                restart();
                const next = { ...filters };
                if (!e.target.value) delete next[key];
                else next[key] = e.target.value === "true";
                setFilters(next);
              }}>
              <option value="">{facets[key]}</option>
              <option value="true">有{facets[key]}</option>
              <option value="false">无{facets[key]}</option>
            </select>
          )}
        </div>}
        {!expanded && tag && <button className="btn btn-xs" onClick={() => { restart(); setTag(""); }}>
          {tag}<X size={12} />
        </button>}
        <div className="vault-tools vault-modes">
          {(Object.keys(modes) as DateField[]).map(key =>
            <button key={key} aria-pressed={field === key}
              onClick={() => { restart(); setField(key); }}>{modes[key][0]}</button>
          )}
          <TimelinePeriod period={period} today={today} rows={matches} dateName={dateName}
            onChange={next => { restart(); setPeriod(next); }} />
          <button aria-expanded={showGroups} onClick={() => { setHelp(false); setExpanded(false); setShowGroups(!showGroups); }}>
            智能分组{groups.length ? " · " + groups.length : ""}
          </button>
          <button aria-pressed={selecting} onClick={() => selecting ? endSelection() : setSelecting(true)}>
            {selecting ? "退出多选" : "多选"}
          </button>
          <span aria-live="polite">{rows.length} 条{period !== "unknown" && count !== rows.length && " · " + (rows.length - count) + " 条时间未知"}</span>
          {(period !== "all" || query || favorites || tag || filterCount > 0) && <button onClick={clear}>重置</button>}
        </div>
        {selecting && <div className="vault-tools batch-bar">
          <strong>已选 {selected.length} 条</strong>
          <button className="btn btn-xs" disabled={!rows.length} onClick={() =>
            setSelection(new Set(rows.slice(0, limit).map(({ item }) => item.id)))}>
            选中已加载 {Math.min(rows.length, limit)} 条
          </button>
          {rows.length > limit && <button className="btn btn-xs" onClick={() =>
            setSelection(new Set(rows.map(({ item }) => item.id)))}>
            全选匹配 {rows.length} 条
          </button>}
          <button className="btn btn-xs" disabled={!selected.length} onClick={() => setSelection(new Set())}>清空选择</button>
          <button className="btn btn-primary btn-sm" disabled={!selected.length || busy} onClick={() => setReview(true)}>批量整理</button>
        </div>}
      </div>
      {review && <OrganizeDialog items={items} selected={selected} onCancel={() => setReview(false)}
        onApply={async edits => { await onOrganize(edits); endSelection(); restart(); }} />}
      {!rows.length && <div className="card empty-state">
        没有符合条件的登录条目
        <button className="btn btn-sm" onClick={clear}>清除筛选和搜索</button>
      </div>}
      {rows.slice(0, limit).map(({ item, revision }, index) => {
        const pinKey = item.pinKey ?? item.id;
        const isPinned = pinned.has(pinKey);
        const day = isPinned ? "置顶" : revision ? dayLabel(revision.timestamp, today) : dateName + "未知";
        const heading = previousDay !== day;
        previousDay = day;
        const context = [item.siteDisplay, item.folderName, item.sourceLabel].filter(Boolean).join(" · ");
        return (
          <div key={item.id}>
            {heading && <h3>{day}{!isPinned && !revision && <small>数据源未提供有效的{dateName}</small>}</h3>}
            <div className={`vault-entry${selecting ? " selecting" : ""}`}>
              {selecting && <input type="checkbox" aria-label={`选择 ${item.name} ${item.username}`}
                checked={selection.has(item.id)} onChange={e => {
                  const next = new Set(selection);
                  if (e.target.checked) next.add(item.id);
                  else next.delete(item.id);
                  setSelection(next);
                }} />}
              <div className="vault-stamp">
                <time title={item[field] ?? undefined}>
                  {isPinned && revision && <small>{dayLabel(revision.timestamp, today)}</small>}
                  {revision ? clock.format(revision.timestamp) : "—"}
                </time>
                <button className="btn btn-icon" aria-pressed={isPinned} title={isPinned ? "取消置顶" : "本次会话置顶"}
                  onClick={() => {
                    onPreferences({ ...preferences, pins: isPinned ? pins.filter(id => id !== pinKey) : [pinKey, ...pins] });
                    if (!isPinned) container.current?.closest(".content-scroll")?.scrollTo(0, 0);
                  }}><Pin size={13} /></button>
              </div>
              <button className="vault-identity" disabled={busy} onClick={() => onEdit(item)}
                onKeyDown={e => {
                  if (e.nativeEvent.isComposing || e.shiftKey || e.altKey) return;
                  if (e.metaKey || e.ctrlKey) {
                    if (e.key.toLowerCase() === "c" && !window.getSelection()?.toString()) {
                      e.preventDefault();
                      if (!e.repeat) void copyUsername(item);
                    }
                    return;
                  }
                  if (e.key === "Escape") search.current?.focus();
                  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                    e.preventDefault();
                    focusRow(index + (e.key === "ArrowDown" ? 1 : -1));
                  }
                }}>
                <strong className="truncate" title={item.name}>
                  {item.favorite && <Star size={12} fill="currentColor" />} {item.name || item.siteDisplay}
                </strong>
                <span className="truncate" title={item.username}>{item.username || "无用户名"}</span>
                <small className="truncate" title={context}>
                  {context}
                </small>
              </button>
              <div className="vault-tags">
                {(Object.keys(tags) as (keyof typeof tags)[]).filter(key => tags[key].has(item.id)).map(key =>
                  <span key={key} className={key === "已知泄露" ? "pill pill-rose" : "pill audit-tag"}>{key}</span>
                )}
                {item.hasTotp && <span className="pill pill-emerald">TOTP</span>}
                {item.passkeyCount > 0 && <span className="pill pill-primary">Passkey</span>}
              </div>
              <SecretCell item={item} onNotify={onNotify} />
              <div className="vault-actions">
                <button className="btn btn-xs copy-user" title="复制用户名" disabled={busy || !item.username.trim()}
                  onClick={() => copyUsername(item)}>复制账号</button>
                <button className="btn btn-icon" title="编辑条目" disabled={busy} onClick={() => onEdit(item)}>
                  <Pencil size={14} />
                </button>
              </div>
            </div>
          </div>
        );
      })}
      {rows.length > limit && <button className="btn vault-more" onClick={() => setLimit(limit + batch)}>
        加载更多（{limit} / {rows.length}）
      </button>}
    </section>
  );
}
