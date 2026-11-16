import assert from "node:assert/strict";
import { test } from "node:test";
import { settingRows, type ObservedSettings } from "./observedSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/cors-request-notes.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

test("CORS request wildcard notes distinguish Authorization without inferring access", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const settings: ObservedSettings = {
        hsts: null,
        nosniff: null,
        framing: null,
        facts: [
          ...c.methodFacts.map((valueKey) => ({ labelKey: "fact.cors.methods", valueKey })),
          ...c.headerFacts.map((valueKey) => ({ labelKey: "fact.cors.headers", valueKey })),
        ],
      };
      const notes = settingRows("cors", settings, t).filter((r) =>
        r.key.startsWith("cors.request"),
      );
      assert.deepEqual(
        notes.map((r) => r.value),
        c.notes.map(t),
      );
      assert.equal(new Set(notes.map((r) => r.key)).size, notes.length);
      assert.deepEqual(settingRows("hsts", settings, t), []);
      for (const corsOrigin of [null, "https://example.test"]) {
        assert.deepEqual(
          settingRows(
            "cors",
            { ...settings, corsOrigin, corsExposure: { names: ["*", "authorization"] } },
            t,
          ).filter((r) => r.key.startsWith("cors.request")),
          notes,
        );
      }
    }
  }
});

test("CORS request wildcard notes do not invent omitted or conflicting observations", () => {
  const settings: ObservedSettings = { hsts: null, nosniff: null, framing: null };
  const notes = (s: ObservedSettings) =>
    settingRows("cors", s, (k) => k).filter((r) => r.key.startsWith("cors.request"));
  assert.deepEqual(notes(settings), []);
  assert.deepEqual(notes({ ...settings, corsExposure: { names: ["*", "authorization"] } }), []);
  for (const labelKey of ["fact.cors.methods", "fact.cors.headers"]) {
    const good = { ...settings, facts: [{ labelKey, valueKey: "value.wildcard" }] };
    assert.ok(notes(good).length > 0);
    for (const valueKey of ["value.unassessed", "value.undeclared", "value.emptyList"]) {
      const conflicting = { ...good, facts: [...good.facts, { labelKey, valueKey }] };
      assert.deepEqual(notes(conflicting), []);
    }
  }
});
