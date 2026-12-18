import type { MaskedItemDto, SiteClusterDto } from "./types";

const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  dateStyle: "medium", timeStyle: "medium", hour12: false,
});

export function parseRevision(value: string | null) {
  // Bitwarden may supply seven fractional digits. WebViews differ in how
  // they parse fractions beyond milliseconds, so compare the remainder separately.
  const match = value?.match(/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$/i);
  if (!match) return null;
  const [, seconds, fraction = "", zone] = match;
  // Reject 24:00 and invalid calendar dates before Date.parse can roll them forward.
  if (Number(seconds.slice(11, 13)) > 23) return null;
  const day = seconds.slice(0, 10);
  const midnight = Date.parse(day + "T00:00:00Z");
  if (!Number.isFinite(midnight) || new Date(midnight).toISOString().slice(0, 10) !== day) return null;
  const digits = fraction.padEnd(9, "0");
  const timestamp = Date.parse(seconds + "." + digits.slice(0, 3) + zone);
  return Number.isFinite(timestamp) ? { timestamp, remainder: Number(digits.slice(3, 9)) } : null;
}

export function formatRevision(value: string | null) {
  const revision = parseRevision(value);
  return revision ? dateFormat.format(revision.timestamp) : "修改时间未知";
}

export type DateField = "revisionDate" | "creationDate" | "passwordRevisionDate";

type Revision = NonNullable<ReturnType<typeof parseRevision>>;

function newestFirst(a: Revision, b: Revision) {
  return b.timestamp - a.timestamp || b.remainder - a.remainder;
}

export function byDate(items: MaskedItemDto[], field: DateField) {
  return items
    .map((item) => ({ item, revision: parseRevision(item[field]) }))
    .sort(({ revision: a }, { revision: b }) =>
      a && b ? newestFirst(a, b) : Number(!!b) - Number(!!a));
}

// Keep only the four visible rows, preserving timeline order even for equal timestamps.
export function overviewChanges(clusters: SiteClusterDto[]) {
  const rows: { item: MaskedItemDto; revision: Revision }[] = [];
  for (const cluster of clusters) {
    for (const item of cluster.items) {
      const revision = parseRevision(item.revisionDate);
      if (!revision) continue;
      const index = rows.findIndex(row => newestFirst(revision, row.revision) < 0);
      if (index < 0) {
        if (rows.length < 4) rows.push({ item, revision });
      } else {
        rows.splice(index, 0, { item, revision });
        if (rows.length > 4) rows.pop();
      }
    }
  }
  return rows;
}

export function recentItems(clusters: SiteClusterDto[], query: string) {
  const q = query.trim().toLowerCase();
  const matches = clusters.flatMap((cluster) => cluster.items).filter((item) =>
    !q || [item.siteDisplay, item.username, item.name, item.folderName]
      .some((field) => field?.toLowerCase().includes(q))
  );
  return byDate(matches, "revisionDate").map(({ item }) => item);
}
