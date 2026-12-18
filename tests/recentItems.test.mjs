import { test } from "node:test";
import assert from "node:assert/strict";
import { recentItems, formatRevision } from "../src/recentItems.ts";

const clusters = [
  { items: [
    { name: "older", siteDisplay: "a.test", revisionDate: "2026-05-03T15:00:00+08:00" },
    { name: "missing", siteDisplay: "a.test", revisionDate: null },
    { name: "latest", siteDisplay: "a.test", revisionDate: "2026-05-03T08:00:00.1234567Z" },
  ] },
  { items: [
    { name: "middle", username: "Alice", siteDisplay: "b.test", revisionDate: "2026-05-03T08:00:00Z" },
    { name: "invalid", siteDisplay: "b.test", revisionDate: "bad" },
    { name: "close", folderName: "Work", siteDisplay: "b.test", revisionDate: "2026-05-03T08:00:00.1234566Z" },
  ] },
];
const names = (query) => recentItems(clusters, query).map((item) => item.name);

test("interleaves sites by instant, keeps unknown dates last and preserves the input", () => {
  const original = structuredClone(clusters);
  assert.deepEqual(names(""), ["latest", "close", "middle", "older", "missing", "invalid"]);
  assert.deepEqual(clusters, original);
  assert.deepEqual(recentItems([...clusters].reverse(), "").slice(0, 2).map(i => i.name), ["latest", "close"]);
});

test("search matches individual entries and keeps chronological order", () => {
  assert.deepEqual(names(" B.TEST "), ["close", "middle", "invalid"]);
  assert.deepEqual(names("alice"), ["middle"]);
  assert.deepEqual(names("WORK"), ["close"]);
  assert.deepEqual(names("Late"), ["latest"]);
  assert.deepEqual(names("unmatched"), []);
});

test("display uses the same local time across zone offsets", () => {
  assert.equal(formatRevision("2026-05-03T15:00:00+08:00"), formatRevision("2026-05-03T07:00:00Z"));
  assert.equal(formatRevision("2026-02-30T00:00:00Z"), "修改时间未知");
  assert.equal(formatRevision(null), "修改时间未知");
  assert.equal(formatRevision("bad"), "修改时间未知");
});
