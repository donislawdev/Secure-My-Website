import assert from "node:assert/strict";
import { test } from "node:test";
import { cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-duplicate-counts.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const policy = {
  directives: { "script-src": ["value.cspSelf"] },
  otherDirectives: false,
  hostSources: {},
  duplicateDirectives: {},
};

test("CSP duplicate counts validate types, presence and a shared budget", () => {
  const { duplicateDirectives: _, ...withoutCounts } = policy;
  for (const c of cases) {
    const p = "counts" in c ? { ...policy, duplicateDirectives: c.counts } : withoutCounts;
    const inventory = { enforced: { policies: [p] } };
    assert.equal(isCspInventory(inventory), c.valid, c.name);
  }
  const full = { ...policy, duplicateDirectives: { "script-src": 127 } };
  assert.equal(isCspInventory({ enforced: { policies: [full, policy] } }), false);
  assert.equal(
    isCspInventory({ enforced: { policies: [{ ...full, otherDirectives: true }] } }),
    false,
  );
  assert.equal(
    isCspInventory({ enforced: { policies: [full] }, reportOnly: { policies: [full] } }),
    true,
  );
});

test("CSP duplicate rows distinguish policies with and without repeats", () => {
  const inventory: unknown = JSON.parse(
    JSON.stringify({
      enforced: {
        policies: [
          {
            ...policy,
            directives: { "script-src": ["value.emptyList"], "img-src": ["value.cspNone"] },
            duplicateDirectives: { "script-src": 2, "img-src": 1 },
          },
          { ...policy, duplicateDirectives: {} },
        ],
      },
      reportOnly: { policies: [{ ...policy, duplicateDirectives: { "script-src": 3 } }] },
    }),
  );
  assert.ok(isCspInventory(inventory));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = cspRows(inventory, t);
    assert.equal(new Set(rows.map((r) => r.key)).size, rows.length);
    const duplicates = rows.filter((r) => r.key.endsWith(".duplicates"));
    assert.deepEqual(
      duplicates.map((r) => r.value),
      ["img-src: 1, script-src: 2", t("csp.duplicatesNone"), "script-src: 3"],
    );
    assert.equal(
      duplicates[2]!.label,
      t("csp.duplicatesLabel").replace(
        "{policy}",
        t("csp.policy").replace("{mode}", t("value.reportOnly")).replace("{number}", "1"),
      ),
    );
    assert.equal(
      rows.find((r) => r.key === "value.enforcement.0.script-src")!.value.split("\n")[0],
      t("value.emptyList"),
    );
    assert.ok(rows.some((r) => r.value === t("csp.duplicatesScope")));
  }
});
