import assert from "node:assert/strict";
import { test } from "node:test";
import { isObservedSettings, settingRows } from "./observedSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/cors-exposure.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const wrap = (corsExposure: unknown) => ({
  hsts: null,
  nosniff: null,
  framing: null,
  corsExposure,
  facts: [],
});

test("CORS exposure rows preserve declared names without inferring browser credentials mode", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const settings: unknown = JSON.parse(JSON.stringify(wrap(c.expected)));
      assert.ok(isObservedSettings(settings));
      const rows = settingRows("cors", settings, t);
      const names = typeof c.expected === "object" ? c.expected.names : [];
      assert.equal(rows[0]!.label, t("cors.exposeHeader"));
      assert.equal(
        rows[0]!.value,
        t(typeof c.expected === "string" ? "cors.expose." + c.expected : "cors.expose.parsed"),
      );
      assert.equal(
        rows.some((r) => r.key === "cors.exposeWildcard"),
        names.includes("*"),
      );
      assert.equal(
        rows.some((r) => r.key === "cors.exposeForbidden"),
        names.some((n) => ["*", "set-cookie", "set-cookie2"].includes(n)),
      );
      if (typeof c.expected === "object") {
        assert.equal(rows[1]!.value, names.length ? names.join(", ") : t("cors.exposeEmpty"));
      }
      assert.equal(rows.at(-1)!.value, t("cors.exposeScope"));
      assert.ok(!JSON.stringify(rows).includes("secret"));
      for (const value of ["value.authorization", "value.wildcard"])
        assert.deepEqual(
          settingRows(
            "cors",
            { ...settings, facts: [{ labelKey: "fact.cors.headers", valueKey: value }] },
            t,
          ).filter((r) => r.key.startsWith("cors.expose")),
          rows,
        );
    }
  }
});

test("CORS exposure imports reject malformed names and enforce exact name budgets", () => {
  const good = wrap({ names: ["etag", "x-request-id"] });
  assert.ok(isObservedSettings(good));
  const bad = structuredClone(good);
  (bad.corsExposure as { names: string[] }).names.push("ETag");
  assert.equal(isObservedSettings(bad), false);
  for (const value of [
    "unknown",
    [],
    {},
    { names: null },
    { names: "etag" },
    { names: [1] },
    { names: [""] },
    { names: ["x y"] },
    { names: ["x\n"] },
    { names: ["\u{e9}"] },
    { names: ["<img>"] },
    { names: ["etag", "etag"] },
    { names: ["ETag"] },
    { names: ["a".repeat(2049)] },
    { names: Array.from({ length: 65 }, (_, i) => "x" + i) },
  ])
    assert.equal(isObservedSettings(wrap(value)), false);
  const names = Array.from(
    { length: 64 },
    (_, i) => "x" + String(i).padStart(2, "0") + "a".repeat(29),
  );
  assert.ok(isObservedSettings(wrap({ names })));
  names[0] += "a";
  assert.equal(isObservedSettings(wrap({ names })), false);
  for (const value of [undefined, null]) {
    const settings = wrap(value);
    assert.ok(isObservedSettings(settings));
    assert.deepEqual(
      settingRows("cors", settings, (k) => k),
      [],
    );
  }
  for (const value of ["missing", "invalid", "limited", { names: [] }])
    assert.ok(isObservedSettings(wrap(value)));
});
