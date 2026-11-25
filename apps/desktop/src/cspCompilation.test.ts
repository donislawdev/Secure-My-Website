import assert from "node:assert/strict";
import { test } from "node:test";
import { cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-compilation-notes.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

interface Case {
  input: string;
  directives: Record<string, string[]>;
  notes: Record<string, string[]>;
}
const keys = [
  "csp.evalBroad",
  "csp.evalWasm",
  "csp.evalWasmRedundant",
  "csp.evalScope",
  "csp.evalNotSelected",
];

test("CSP compilation categories preserve limits and independent modes", () => {
  const t = (key: string) => (en as Record<string, string>)[key] ?? key;
  const full = {
    enforced: {
      policies: Array.from({ length: 32 }, () => ({
        directives: {
          "default-src": ["value.cspSelf", "value.cspNone", "value.cspInline", "value.cspWasmEval"],
        },
        otherDirectives: false,
        hostSources: {},
        duplicateDirectives: {},
      })),
    },
    reportOnly: {
      policies: [
        {
          directives: { "script-src": ["value.cspEval"] },
          otherDirectives: false,
          hostSources: {},
          duplicateDirectives: {},
        },
      ],
    },
  };
  assert.ok(isCspInventory(full));
  const text = cspRows(full, t)
    .map((r) => r.value)
    .join("\n");
  assert.equal(text.split(t("csp.evalWasm")).length - 1, 32);
  assert.equal(text.split(t("csp.evalBroad")).length - 1, 1);
  full.enforced.policies[0]!.directives["default-src"].push("value.cspEval");
  assert.equal(isCspInventory(full), false);
  for (const values of [["value.cspWasmEval", "value.cspWasmEval"], ["value.cspWasmEvalFuture"]]) {
    assert.equal(
      isCspInventory({
        enforced: {
          policies: [
            {
              directives: { "script-src": values },
              otherDirectives: false,
              hostSources: {},
              duplicateDirectives: {},
            },
          ],
        },
      }),
      false,
    );
  }
});

test("CSP compilation details separate JavaScript and Wasm without mixing source lists", () => {
  assert.equal(cases.length, 16);
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    for (const c of cases as Case[]) {
      const policies = [
        {
          directives: c.directives,
          otherDirectives: false,
          hostSources: {},
          duplicateDirectives: {},
        },
        {
          directives: { "script-src": ["value.cspNone"] },
          otherDirectives: false,
          hostSources: {},
          duplicateDirectives: {},
        },
      ];
      const inventory: unknown = JSON.parse(
        JSON.stringify({ enforced: { policies }, reportOnly: { policies } }),
      );
      assert.ok(isCspInventory(inventory), c.input);
      const rows = cspRows(inventory, t);
      for (const mode of ["value.enforcement", "value.reportOnly"]) {
        for (const name of Object.keys(c.directives)) {
          const row = rows.find((r) => r.key === `${mode}.0.${name}`)!;
          for (const key of keys) {
            assert.notEqual(t(key), key);
            assert.equal(
              row.value.split("\n").includes(t(key)),
              c.notes[name]?.includes(key) ?? false,
              `${c.input}: ${name}: ${key}`,
            );
          }
        }
      }
      for (const key of keys) {
        const count = Object.values(c.notes).filter((v) => v.includes(key)).length * 2;
        assert.equal(
          rows.flatMap((r) => r.value.split("\n")).filter((v) => v === t(key)).length,
          count,
        );
      }
    }
    for (const list of [
      "limit",
      "unsupported",
      { policies: [] },
      {
        policies: [
          {
            directives: { "script-src": ["value.otherExpressions"] },
            otherDirectives: false,
            hostSources: {},
            duplicateDirectives: {},
          },
        ],
      },
    ]) {
      const inventory: unknown = { enforced: list };
      assert.ok(isCspInventory(inventory));
      assert.ok(cspRows(inventory, t).every((r) => keys.every((key) => !r.value.includes(t(key)))));
    }
  }
});
