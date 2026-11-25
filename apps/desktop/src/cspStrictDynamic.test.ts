import assert from "node:assert/strict";
import { test } from "node:test";
import { cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-strict-dynamic-notes.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

interface Case {
  input: string;
  directives: Record<string, string[]>;
  notes: Record<string, string[]>;
}
const keys = [
  "csp.strictDynamicScripts",
  "csp.strictDynamicTrust",
  "csp.strictDynamicNoSeed",
  "csp.strictDynamicHandlers",
];

test("CSP strict-dynamic explanations stay within selected script lists and policies", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    for (const c of cases as Case[]) {
      const policy = {
        directives: c.directives,
        otherDirectives: false,
        hostSources: {},
        duplicateDirectives: {},
      };
      const inventory: unknown = JSON.parse(
        JSON.stringify({
          enforced: {
            policies: [
              policy,
              {
                directives: { "script-src": ["value.cspNonce"] },
                otherDirectives: false,
                hostSources: {},
                duplicateDirectives: {},
              },
            ],
          },
          reportOnly: { policies: [policy] },
        }),
      );
      assert.ok(isCspInventory(inventory), c.input);
      const rows = cspRows(inventory, t);
      for (const mode of ["value.enforcement", "value.reportOnly"]) {
        for (const name of Object.keys(c.directives)) {
          const row = rows.find((r) => r.key === `${mode}.0.${name}`)!;
          for (const key of keys) {
            assert.notEqual(t(key), key);
            assert.equal(
              row.value.split("\n").filter((line) => line === t(key)).length,
              Number(c.notes[name]?.includes(key) ?? false),
              `${c.input}: ${name}: ${key}`,
            );
          }
        }
      }
      for (const key of keys) {
        const expected = Object.values(c.notes).filter((notes) => notes.includes(key)).length * 2;
        assert.equal(
          rows.flatMap((r) => r.value.split("\n")).filter((line) => line === t(key)).length,
          expected,
        );
      }
      assert.ok(!JSON.stringify(rows).includes("private-canary"));
    }
    for (const list of ["limit", "unsupported", { policies: [] }]) {
      const inventory: unknown = { enforced: list };
      assert.ok(isCspInventory(inventory));
      assert.ok(cspRows(inventory, t).every((r) => keys.every((k) => !r.value.includes(t(k)))));
    }
    const separated = {
      enforced: {
        policies: [
          {
            directives: { "script-src": ["value.cspStrictDynamic"] },
            otherDirectives: false,
            hostSources: {},
            duplicateDirectives: {},
          },
        ],
      },
      reportOnly: {
        policies: [
          {
            directives: { "script-src": ["value.cspNonce"] },
            otherDirectives: false,
            hostSources: {},
            duplicateDirectives: {},
          },
        ],
      },
    };
    assert.ok(isCspInventory(separated));
    const rows = cspRows(separated, t);
    assert.ok(
      rows
        .find((r) => r.key === "value.enforcement.0.script-src")!
        .value.includes(t("csp.strictDynamicNoSeed")),
    );
    assert.ok(
      !rows
        .find((r) => r.key === "value.reportOnly.0.script-src")!
        .value.includes(t("csp.strictDynamicScripts")),
    );
  }
});
