import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import cases from "../../../crates/header-audit/tests/fixtures/cache-policies.json" with { type: "json" };
import { cacheNotes, cacheRows, isCachePolicy, type CachePolicy } from "./cache.ts";
import { evidenceNote } from "./checks.ts";
import { isObservedSettings, settingRows, settingState } from "./observedSettings.ts";

const dictionaries = [en, pl] as Record<string, string>[];
const empty = { facts: [], hsts: null, nosniff: null, framing: null };

test("cache policies open in the same shapes the Rust reader accepts", () => {
  // The Rust import contract reads the same file.
  assert.ok(cases.filter((c) => !c.valid).length >= 32);
  for (const c of cases) {
    assert.equal(isCachePolicy(c.policy), c.valid, c.name);
    assert.equal(isObservedSettings({ ...empty, cache: c.policy }), c.valid, c.name);
  }
  // Without the policy a report still opens, as it does in Rust.
  assert.ok(isObservedSettings(empty));
  assert.ok(isObservedSettings({ ...empty, cache: null }));
});

test("rows name both caches, the cookie, the directives and every note in both languages", () => {
  const policy: CachePolicy = {
    directives: ["public", "max-age", "stale-while-revalidate"],
    otherDirectives: 2,
    browser: { reuses: "30" },
    shared: "perToken",
    sharedCookie: "notStored",
    notes: [...cacheNotes],
  };
  assert.ok(isCachePolicy(policy));
  for (const dictionary of dictionaries) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return dictionary[key]!;
    };
    const rows = cacheRows(policy, t);
    assert.deepEqual(
      rows.map((row) => row.label),
      [
        t("cache.browser"),
        t("cache.shared"),
        t("cache.sharedCookie"),
        t("cache.directives"),
      ].concat(cacheNotes.map(() => t("cache.note"))),
    );
    assert.equal(rows[0]!.value, t("cache.reuse.seconds").replace("{seconds}", "30"));
    assert.equal(rows[1]!.value, t("cache.reuse.perToken"));
    assert.equal(rows[2]!.value, t("cache.reuse.notStored"));
    assert.equal(
      rows[3]!.value,
      `public, max-age, stale-while-revalidate, ${t("cache.otherDirectives").replace("{count}", "2")}`,
    );
    assert.equal(new Set(rows.map((row) => row.key)).size, rows.length);
    for (const word of ["notStored", "afterCheck", "heuristic"] as const)
      assert.equal(cacheRows({ ...policy, browser: word }, t)[0]!.value, t(`cache.reuse.${word}`));
    // Without a cookie the row is not there, as in Rust.
    const { sharedCookie: _cookie, ...withoutCookie } = policy;
    for (const without of [withoutCookie, { ...withoutCookie, sharedCookie: null }])
      assert.deepEqual(
        cacheRows(without, t).map((row) => row.key),
        rows.filter((row) => row.key !== "cache.sharedCookie").map((row) => row.key),
      );
    assert.equal(
      cacheRows({ ...policy, directives: [], otherDirectives: 0 }, t)[3]!.value,
      t("cache.directivesNone"),
    );
    const settings = { ...empty, cache: policy };
    assert.deepEqual(settingRows("cache", settings, t), rows);
    assert.deepEqual(settingRows("disclosure", settings, t), []);
  }
});

test("the state says whether Cache-Control was sent, and the scope note always shows", () => {
  const finding = {
    id: "cache",
    status: "review" as const,
    titleKey: "check.cache",
    detailKey: "detail.cacheBrowser",
    guidanceKey: "guidance.cache",
  };
  const policy: CachePolicy = {
    directives: [],
    otherDirectives: 0,
    browser: "heuristic",
    shared: "notStored",
    notes: [],
  };
  assert.equal(settingState(finding, { ...empty, cache: policy }), "state.absent");
  assert.equal(
    settingState(finding, { ...empty, cache: { ...policy, otherDirectives: 1 } }),
    "state.present",
  );
  assert.equal(settingState(finding, empty), "state.unknown");
  assert.equal(evidenceNote("cache", 0), "cache.scope");
  for (const key of [
    "detail.cacheShared",
    "detail.cacheSharedCopy",
    "detail.cacheBrowser",
    "detail.cacheNoStore",
    "detail.cacheNotStorable",
    "detail.cacheCookieShared",
    "detail.cacheCookieCopy",
    "detail.cacheCookieNotShared",
    "detail.cacheNoMarker",
    "detail.cacheRefused",
  ]) {
    for (const dictionary of dictionaries) {
      for (const prefix of ["detail.", "observed."])
        assert.ok(Object.hasOwn(dictionary, key.replace("detail.", prefix)), key);
    }
    assert.notEqual(settingState({ ...finding, detailKey: key }, empty), undefined);
  }
});
