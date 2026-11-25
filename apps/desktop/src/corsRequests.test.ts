import assert from "node:assert/strict";
import { test } from "node:test";
import { isObservedSettings, settingRows } from "./observedSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/cors-request-lists.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const wrap = (corsRequests: unknown) => ({
  hsts: null,
  nosniff: null,
  framing: null,
  corsRequests,
  facts: [],
});

test("CORS request lists preserve exact methods and normalized header names in both languages", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key));
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const settings: unknown = wrap(c.expected);
      assert.ok(isObservedSettings(settings));
      const rows = settingRows("cors", settings, t);
      for (const [key, list] of [
        ["fact.cors.methods", c.expected.methods],
        ["fact.cors.headers", c.expected.headers],
      ] as const) {
        const expected =
          typeof list === "object"
            ? list.names.length
              ? list.names.join(", ")
              : t("cors.listEmpty")
            : t(list === "missing" ? "cors.listMissing" : "cors.listInvalid");
        assert.equal(rows.find((r) => r.key === key)!.value, expected);
        assert.equal(rows.filter((r) => r.key === key).length, 1);
      }
      assert.ok(rows.some((r) => r.value === t("cors.requestScopeNote")));
      assert.deepEqual(settingRows("hsts", settings, t), []);
    }
  }
});

test("CORS request list imports reject invalid names, limits and list facts", () => {
  const good = {
    methods: { names: ["GET", "get"] },
    headers: { names: ["x-custom", "authorization"] },
  };
  assert.ok(isObservedSettings(wrap(good)));
  for (const list of [
    "bad",
    {},
    [],
    { names: null },
    { names: [1] },
    { names: [""] },
    { names: ["a b"] },
    { names: ["a\n"] },
    { names: ["\u{e9}"] },
    { names: ["a", "a"] },
    { names: ["a".repeat(2049)] },
    { names: Array.from({ length: 65 }, (_, i) => "x" + i) },
  ]) {
    for (const side of ["methods", "headers"])
      assert.equal(isObservedSettings(wrap({ ...good, [side]: list })), false);
  }
  assert.equal(isObservedSettings(wrap({ ...good, headers: { names: ["X-Custom"] } })), false);
  for (const partial of [{}, { methods: "missing" }, { headers: "missing" }])
    assert.equal(isObservedSettings(wrap(partial)), false);
  // The lists have a structured field and are never stored as facts.
  for (const labelKey of ["fact.cors.methods", "fact.cors.headers"]) {
    const facts = [{ labelKey, valueKey: "value.wildcard" }];
    assert.equal(isObservedSettings({ ...wrap(undefined), facts }), false);
    assert.equal(isObservedSettings({ ...wrap(good), facts }), false);
  }
  const names = Array.from(
    { length: 64 },
    (_, i) => "x" + String(i).padStart(2, "0") + "a".repeat(29),
  );
  const boundary = { methods: { names: [...names] }, headers: { names: [...names] } };
  assert.ok(isObservedSettings(wrap(boundary)));
  boundary.methods.names[0] += "a";
  assert.equal(isObservedSettings(wrap(boundary)), false);
  for (const value of [undefined, null]) {
    const settings = wrap(value);
    assert.ok(isObservedSettings(settings));
    assert.deepEqual(
      settingRows("cors", settings, (k) => k),
      [],
    );
  }
});
