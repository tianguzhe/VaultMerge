import { compileSearch, type SearchContext } from "./search.ts";
import type { MaskedItemDto, SecurityAuditDto, BatchOrganizeEdit } from "./types";
import { byDate, type DateField } from "./recentItems.ts";

export const facets = {
  hasPassword: "密码", hasTotp: "TOTP", passkey: "Passkey",
  hasNotes: "备注", website: "网址", folder: "文件夹",
};
export type Filters = Partial<Record<keyof typeof facets, boolean>>;

export function browse(items: MaskedItemDto[], field: DateField, query: string, favorites: boolean, filters: Filters, context: SearchContext = {}) {
  const matches = compileSearch(query, context);
  const conditions = Object.entries(filters);
  return byDate(items.filter(item => {
    if (favorites && !item.favorite) return false;
    if (conditions.length) {
      const flags = {
        hasPassword: item.hasPassword, hasTotp: item.hasTotp, passkey: item.passkeyCount > 0,
        hasNotes: item.hasNotes, website: item.uris.length > 0, folder: !!item.folderName,
      };
      if (!conditions.every(([key, value]) => flags[key as keyof Filters] === value)) return false;
    }
    return matches(item);
  }), field);
}

const dayFormat = new Intl.DateTimeFormat("zh-CN", { year: "numeric", month: "long", day: "numeric" });

export function dayLabel(timestamp: number, today: Date) {
  const date = new Date(timestamp);
  if (date.toDateString() === today.toDateString()) return "今天";
  const yesterday = new Date(today);
  yesterday.setDate(today.getDate() - 1);
  return date.toDateString() === yesterday.toDateString() ? "昨天" : dayFormat.format(date);
}

export function accountKey(username: string) {
  return username.trim().toLowerCase();
}

export function accountDirectory(items: MaskedItemDto[]) {
  const groups = new Map<string, {
    key: string;
    label: string;
    sites: Set<string>;
    total: number;
    withoutTotp: number;
    passkeys: number;
  }>();
  for (const item of items) {
    const key = accountKey(item.username);
    if (!key) continue;
    let group = groups.get(key);
    if (!group) {
      group = { key, label: item.username.trim(), sites: new Set(), total: 0, withoutTotp: 0, passkeys: 0 };
      groups.set(key, group);
    }
    group.total++;
    if (!item.hasTotp) group.withoutTotp++;
    if (item.passkeyCount > 0) group.passkeys++;
    // Match the backend's site clusters. Name-only fallback keys aren't sites.
    if (item.siteKey && !item.siteKey.startsWith("name:")) group.sites.add(item.siteKey);
  }
  return Array.from(groups.values()).sort((a, b) =>
    b.sites.size - a.sites.size || b.total - a.total || a.key.localeCompare(b.key)
  );
}

export const shortcuts: { label: string; filters: Filters }[] = [
  { label: "有密码无 TOTP", filters: { hasPassword: true, hasTotp: false } },
  { label: "仅 Passkey", filters: { hasPassword: false, passkey: true } },
  { label: "未归类", filters: { folder: false } },
  { label: "无网址", filters: { website: false } },
  { label: "无密码和 Passkey", filters: { hasPassword: false, passkey: false } },
];

export function auditTags(audit: SecurityAuditDto) {
  return {
    "密码复用": new Set(audit.reuseGroups.flatMap(group => group.items.map(item => item.id))),
    "弱密码": new Set(audit.weakItems.map(row => row.item.id)),
    "已知泄露": new Set(audit.breachedItems.map(row => row.item.id)),
    "不安全网址": new Set(audit.unsecuredItems.map(row => row.item.id)),
  };
}

export function organizePreview(items: MaskedItemDto[], folder?: string, favorite?: boolean) {
  return items.flatMap(item => {
    const target = folder === undefined ? item.folderName : folder.trim() || null;
    const starred = favorite ?? item.favorite;
    if (target === item.folderName && starred === item.favorite) return [];
    const edit: BatchOrganizeEdit = {
      id: item.id, oldFolder: item.folderName, oldFavorite: item.favorite,
      oldRevision: item.revisionDate, folder: target ?? "", favorite: starred,
    };
    return [{ edit, label: [item.name, item.username, item.sourceLabel, item.isOrganizationItem && "组织条目（仅本地）"].filter(Boolean).join(" · ") }];
  });
}

export interface SmartGroup {
  name: string;
  query: string;
  account: string;
  favorites: boolean;
  filters: Filters;
  tag: keyof ReturnType<typeof auditTags> | "";
  field: DateField;
  period: Period;
}

export interface VaultPreferences {
  pins: string[];
  groups: SmartGroup[];
}

export function pinFirst(rows: ReturnType<typeof byDate>, pins: string[]) {
  if (!pins.length) return rows;
  const rank = new Map(pins.map((id, index) => [id, index]));
  const pinned: typeof rows = [];
  const rest: typeof rows = [];
  for (const row of rows) {
    (rank.has(row.item.pinKey ?? row.item.id) ? pinned : rest).push(row);
  }
  pinned.sort((a, b) => rank.get(a.item.pinKey ?? a.item.id)! - rank.get(b.item.pinKey ?? b.item.id)!);
  return pinned.concat(rest);
}

export const periods = {
  all: "全部日期", today: "今天", yesterday: "昨天", week: "近 7 天",
  month: "近 30 天", unknown: "时间未知",
};
export type Period = keyof typeof periods | { start: string; end: string };

export function localDate(date: Date) {
  return [String(date.getFullYear()).padStart(4, "0"), String(date.getMonth() + 1).padStart(2, "0"),
    String(date.getDate()).padStart(2, "0")].join("-");
}

export function periodLabel(period: Period) {
  if (typeof period === "string") return periods[period];
  return period.start === period.end ? period.start : period.start + " 至 " + period.end;
}

// Calendar days can be 23 or 25 hours long. Use local midnight and an exclusive upper bound.
export function inPeriod(rows: ReturnType<typeof byDate>, period: Period, today: Date) {
  if (period === "all") return rows;
  if (period === "unknown") return rows.filter(row => !row.revision);
  const midnight = (offset: number) => new Date(today.getFullYear(), today.getMonth(), today.getDate() + offset).getTime();
  let start: number;
  let end: number;
  if (typeof period === "string") {
    start = midnight({ today: 0, yesterday: -1, week: -6, month: -29 }[period]);
    end = midnight(period === "yesterday" ? 0 : 1);
  } else {
    start = new Date(period.start + "T00:00:00").getTime();
    const last = new Date(period.end + "T00:00:00");
    end = last.setDate(last.getDate() + 1);
  }
  return rows.filter(({ revision }) => revision && revision.timestamp >= start && revision.timestamp < end);
}
