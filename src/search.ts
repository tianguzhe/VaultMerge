import type { MaskedItemDto } from "./types";
import { parseRevision } from "./recentItems.ts";

export interface SearchContext {
  duplicates?: Set<string>;
  weak?: Set<string>;
  now?: number;
}

type Predicate = (item: MaskedItemDto) => boolean;

export function compileSearch(query: string, context: SearchContext) {
  const now = context.now ?? Date.now();
  const predicates: Predicate[] = [];
  const keywords: string[] = [];
  const flags = new Map<string, Predicate>([
    ["has:totp", i => i.hasTotp],
    ["has:passkey", i => i.passkeyCount > 0],
    ["has:password", i => i.hasPassword],
    ["has:notes", i => i.hasNotes],
    ["has:folder", i => !!i.folderName],
    ["has:url", i => !!i.uris.length],
    ["is:favorite", i => i.favorite],
    ["is:duplicate", i => context.duplicates?.has(i.id) ?? false],
    ["is:weak", i => context.weak?.has(i.id) ?? false],
  ]);
  for (const raw of query.toLowerCase().match(/(?:[^\s"]+|"[^"]*")+/g) ?? []) {
    const token = raw.replaceAll('"', "");
    if (!token) continue;
    const exclude = token.startsWith("-");
    const term = exclude ? token.slice(1) : token;
    let test = flags.get(term);
    const text = /^(email|user|folder|site|source):(.+)$/.exec(term);
    const days = /^(modified|created|changed):([1-9]\d{0,4})d$/.exec(term);
    if (text) {
      const [, key, value] = text;
      if (key === "email") {
        test = i => {
          const email = i.username.trim().toLowerCase();
          return value.includes("@") ? email === value : email.endsWith("@" + value);
        };
      } else {
        const field = key === "user" ? "username" : key === "folder" ? "folderName" :
          key === "site" ? "siteDisplay" : "sourceLabel";
        test = i => !!i[field]?.toLowerCase().includes(value);
      }
    } else if (days) {
      const field = days[1] === "modified" ? "revisionDate" : days[1] === "created" ? "creationDate" : "passwordRevisionDate";
      const start = now - Number(days[2]) * 86400000;
      test = i => {
        const date = parseRevision(i[field]);
        return !!date && date.timestamp >= start && date.timestamp <= now;
      };
    }
    if (test) {
      const predicate = test;
      predicates.push(exclude ? item => !predicate(item) : predicate);
    } else {
      // Keep URLs, host:port and unknown operators searchable as literal text.
      keywords.push(token);
    }
  }
  return (item: MaskedItemDto) => {
    if (!predicates.every(test => test(item))) return false;
    if (!keywords.length) return true;
    const text = [item.name, item.username, item.siteDisplay, item.folderName, item.sourceLabel, ...item.uris]
      .join("\n").toLowerCase();
    return keywords.every(word => text.includes(word));
  };
}
