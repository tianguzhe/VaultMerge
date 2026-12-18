import { test } from "node:test";
import assert from "node:assert/strict";
import { inPeriod, localDate, periodLabel, pinFirst, auditTags, organizePreview, accountDirectory, accountKey, browse, dayLabel, shortcuts } from "../src/vaultBrowser.ts";

const dates = [1, 2, 3].map(day => "2026-01-0" + day + "T09:00:00Z");
const items = dates.map((revisionDate, i) => ({
  id: i, name: "Account " + i, username: "User" + i + "@example.org",
  revisionDate, creationDate: dates[2 - i], passwordRevisionDate: i === 1 ? dates[0] : null,
  favorite: i !== 0, hasPassword: true, hasTotp: i === 2, hasNotes: i === 1,
  passkeyCount: i, folderName: i ? "Work" : null,
  uris: i ? ["https://login.example.org"] : [], sourceLabel: "Demo",
}));
const ids = (field, q = "", favorite = false, filters = {}) =>
  browse(items, field, q, favorite, filters).map(({item}) => item.id);

test("each timeline uses its own field and never guesses password dates", () => {
  assert.deepEqual(ids("revisionDate"), [2, 1, 0]);
  assert.deepEqual(ids("creationDate"), [0, 1, 2]);
  assert.deepEqual(ids("passwordRevisionDate"), [1, 0, 2]);
  assert.equal(browse(items, "passwordRevisionDate", "", false, {})[1].revision, null);
});

test("filters intersect with favorites and multi-field search", () => {
  assert.deepEqual(ids("revisionDate", " Work   LOGIN.Example   Demo ", true,
    {hasPassword: true, passkey: true, hasTotp: false, hasNotes: true, folder: true, website: true}), [1]);
  assert.deepEqual(ids("revisionDate", "USER2@"), [2]);
  assert.deepEqual(ids("revisionDate", "", true, {folder: false}), []);
  assert.deepEqual(ids("revisionDate", "", false, {website: false}), [0]);
});

test("local calendar labels handle year changes and daylight saving", () => {
  const today = new Date(2026, 0, 1, 12);
  assert.equal(dayLabel(new Date(2025, 11, 31, 23, 59).getTime(), today), "昨天");
  assert.equal(dayLabel(new Date(2026, 0, 1, 0, 1).getTime(), today), "今天");
  assert.equal(dayLabel(new Date(2026, 2, 8, 0, 30).getTime(), new Date(2026, 2, 9, 0, 15)), "昨天");
});

test("10,000 entries remain searchable beyond the first batch", () => {
  const large = Array.from({ length: 10000 }, (_, i) => ({ ...items[0], name: "entry" + i }));
  assert.equal(browse(large, "revisionDate", "entry9999", false, {})[0].item.name, "entry9999");
});

test("directory ranks distinct primary sites, separates aliases and ignores blank usernames", () => {
  const records = [
    ["  Alice@Example.org ", "example.org"], ["alice@example.org", "example.org"],
    ["ALICE@example.org", "other.org"], ["alice+work@example.org", "other.org"],
    ["", "other.org"], ["   ", "empty"], ["bob", "name:bob"],
  ].map(([username, siteKey], i) => ({ ...items[i % 3], username, siteKey }));
  const groups = accountDirectory(records);
  assert.deepEqual(groups.map(g => [g.key, g.sites.size, g.total]), [
    ["alice@example.org", 2, 3], ["alice+work@example.org", 1, 1], ["bob", 0, 1],
  ]);
  assert.equal(groups[0].withoutTotp, 2);
  assert.equal(groups[0].passkeys, 2);
  assert.equal(records.filter(r => accountKey(r.username) === groups[0].key).length, 3);
});

test("quick filters distinguish passkey-only, missing credentials and missing TOTP", () => {
  const records = [...items, { ...items[2], id: 3, hasPassword: false }, { ...items[0], id: 4, hasPassword: false }];
  const results = Object.fromEntries(shortcuts.map(({label, filters}) =>
    [label, browse(records, "revisionDate", "", false, filters).map(row => row.item.id)]));
  assert.deepEqual(results["仅 Passkey"], [3]);
  assert.deepEqual(results["有密码无 TOTP"], [1, 0]);
  assert.deepEqual(results["无密码和 Passkey"], [4]);
  assert.deepEqual(results["未归类"], [0, 4]);
  assert.deepEqual(results["无网址"], [0, 4]);
});

test("batch preview skips unchanged items and sends only organization metadata", () => {
  const records = items.map(item => ({ ...item, maskedPassword: "private", passwordFingerprint: "salted" }));
  assert.deepEqual(organizePreview(records), []);
  const edits = organizePreview(records, "  Work ", true);
  assert.equal(edits.length, 1);
  assert.deepEqual(edits[0].edit, {
    id: 0, oldFolder: null, oldFavorite: false, oldRevision: dates[0], folder: "Work", favorite: true,
  });
  assert.deepEqual(organizePreview(records, "").map(({edit}) => [edit.id,edit.folder,edit.favorite]),
    [[1, "", true], [2, "", true]]);
  assert.deepEqual(organizePreview(records, undefined, false).map(({edit}) => edit.folder), ["Work","Work"]);
  assert.equal(records[0].folderName, null);
});

test("audit tags use only reported results and deduplicate item IDs", () => {
  const tags = auditTags({
    weakItems: [{item:items[0]}], breachedItems: [], unsecuredItems: [{item:items[1]}],
    reuseGroups: [{items:[items[0],items[1]]},{items:[items[1],items[2]]}],
  });
  assert.equal(tags["密码复用"].size,3);
  assert.equal(tags["已知泄露"].size,0);
  assert.ok(tags["弱密码"].has(0));
  assert.ok(tags["不安全网址"].has(1));
});

test("pins preserve timeline order, stay within search scope and follow refreshed IDs", () => {
  const records = items.map((item, i) => ({...item, id: String(i), pinKey: i === 0 ? "cloud-a" : null}));
  const pins = ["1", "cloud-a", "missing"];
  const rows = browse(records, "revisionDate", "", false, {});
  assert.deepEqual(pinFirst(rows, pins).map(r => r.item.id), ["1","0","2"]);
  assert.deepEqual(rows.map(r => r.item.id), ["2","1","0"]);
  assert.deepEqual(pinFirst(browse(records, "revisionDate", "User2@", false, {}), pins).map(r => r.item.id), ["2"]);
  const next = records.map(r => r.pinKey ? {...r, id:"new-id"} : r);
  assert.deepEqual(pinFirst(browse(next,"revisionDate","",false,{}),pins).map(r => r.item.id), ["1","new-id","2"]);
});

test("field search combines exclusions, quoted phrases, audit and duplicate membership", () => {
  const data = items.map(i => ({...i, folderName: "Work Space", siteDisplay:"login.test"}));
  const context = {weak:new Set([1]), duplicates:new Set([1,2])};
  const match = q => browse(data, "revisionDate", q, false, {}, context).map(row => row.item.id);
  assert.deepEqual(match('email:EXAMPLE.org -has:totp is:favorite folder:"work space"'), [1]);
  assert.deepEqual(match("is:duplicate is:weak"), [1]);
  assert.deepEqual(match("email:user2@example.org has:passkey site:login source:demo"), [2]);
  assert.deepEqual(match("email:ample.org"), []);
  assert.deepEqual(match("https://login.example.org"), [2,1]);
  assert.deepEqual(match("is:duplicate -is:weak"), [2]);
  assert.deepEqual(match('user:user0 -has:url'), [0]);
});

test("relative dates respect the selected field and exclude future or missing values", () => {
  const context = {now: Date.parse(dates[1])};
  const match = q => browse(items, "revisionDate", q, false, {}, context).map(row => row.item.id);
  assert.deepEqual(match("modified:1d"), [1,0]);
  assert.deepEqual(match("created:1d"), [2,1]);
  assert.deepEqual(match("changed:1d"), [1]);
  assert.deepEqual(match("modified:0d"), []);
  assert.deepEqual(match("changed:1d -has:passkey"), []);
});

test("local date presets span whole calendar days across New Year", () => {
  const today = new Date(2026, 0, 1, 12);
  const rows = [-30, -29, -7, -6, -1, 0, 1].map(offset => ({
    offset, revision: {timestamp: new Date(2026, 0, 1 + offset, 0).getTime()},
  }));
  rows.push({offset: null, revision: null});
  const offsets = period => inPeriod(rows, period, today).map(r => r.offset);
  assert.equal(localDate(today), "2026-01-01");
  assert.deepEqual(offsets("today"), [0]);
  assert.deepEqual(offsets("yesterday"), [-1]);
  assert.deepEqual(offsets("week"), [-6, -1, 0]);
  assert.deepEqual(offsets("month"), [-29, -7, -6, -1, 0]);
  assert.deepEqual(offsets("unknown"), [null]);
  assert.equal(inPeriod(rows, "all", today), rows);
});

test("custom ranges include both endpoints on short and long DST days", () => {
  for (const [month, day] of [[2, 8], [10, 1]]) {
    const date = new Date(2026, month, day);
    const next = new Date(2026, month, day + 1);
    const rows = [+date - 1, +date, +next - 1, +next].map(timestamp => ({revision:{timestamp}}));
    const single = { start: localDate(date), end: localDate(date) };
    assert.equal(periodLabel(single), single.start);
    assert.deepEqual(inPeriod(rows, single, next), rows.slice(1, 3));
    assert.deepEqual(inPeriod(rows, "yesterday", next), rows.slice(1, 3));
    assert.deepEqual(inPeriod(rows, {...single, end: localDate(next)}, next), rows.slice(1));
  }
});

test("date filters follow active timeline and apply before pins", () => {
  const today = new Date(dates[0]);
  const select = (field, period) => pinFirst(inPeriod(browse(items, field, "", false, {}), period, today), [1]).map(r => r.item.id);
  assert.deepEqual(select("revisionDate", "today"), [0]);
  assert.deepEqual(select("creationDate", "today"), [2]);
  assert.deepEqual(select("passwordRevisionDate", "today"), [1]);
  assert.deepEqual(select("passwordRevisionDate", "unknown"), [0, 2]);
});
