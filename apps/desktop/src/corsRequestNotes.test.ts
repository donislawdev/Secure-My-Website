import assert from "node:assert/strict";
import { test } from "node:test";
import { corsRequestNotes, isCorsRequestLists } from "./corsRequests.ts";
import { settingRows, type ObservedSettings } from "./observedSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/cors-request-notes.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const empty: ObservedSettings = { hsts: null, nosniff: null, framing: null, facts: [] };

test("CORS request wildcard notes match the engine and distinguish Authorization", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const lists: unknown = c.lists;
      if (!isCorsRequestLists(lists)) throw new Error(JSON.stringify(c.lists));
      const notes = corsRequestNotes(lists, t);
      assert.deepEqual(
        notes.map((r) => r.value),
        c.notes.map(t),
      );
      assert.equal(new Set(notes.map((r) => r.key)).size, notes.length);
      const settings = { ...empty, corsRequests: lists };
      const rows = settingRows("cors", settings, t).filter((r) => r.key.startsWith("cors.request"));
      const scope = {
        key: "cors.requestScope",
        label: t("cors.requestScope"),
        value: t("cors.requestScopeNote"),
      };
      assert.deepEqual(rows, [...notes, scope]);
      assert.deepEqual(settingRows("hsts", settings, t), []);
      // Allow-Origin and exposed headers never change the request notes.
      for (const corsOrigin of [null, "https://example.test"]) {
        assert.deepEqual(
          settingRows(
            "cors",
            { ...settings, corsOrigin, corsExposure: { names: ["*", "authorization"] } },
            t,
          ).filter((r) => r.key.startsWith("cors.request")),
          rows,
        );
      }
    }
  }
});

test("CORS request notes appear only with recorded request lists", () => {
  const notes = (s: ObservedSettings) =>
    settingRows("cors", s, (k) => k).filter((r) => r.key.startsWith("cors.request"));
  assert.deepEqual(notes(empty), []);
  assert.deepEqual(notes({ ...empty, corsExposure: { names: ["*", "authorization"] } }), []);
});
