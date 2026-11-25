import assert from "node:assert/strict";
import { test } from "node:test";
import { cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-unsafe-hashes-notes.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

interface Note {
  contexts: string[];
  noHash?: boolean;
  broadInline?: boolean;
  broadContexts?: string[];
}
interface Case {
  input: string;
  directives: Record<string, string[]>;
  notes: Record<string, Note>;
}

test("CSP unsafe-hashes explanations follow selected attribute lists without combining policies", () => {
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
          directives: { "default-src": ["value.cspHash"] },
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
        for (const [name, values] of Object.entries(c.directives)) {
          const row = rows.find((r) => r.key === `${mode}.0.${name}`)!;
          assert.equal(
            row.value.includes(t("value.cspUnsafeHashes")),
            values.includes("value.cspUnsafeHashes"),
          );
          const note = c.notes[name];
          const contexts = note?.contexts ?? [];
          const broad = note?.broadInline ? contexts : (note?.broadContexts ?? []);
          const expected: [string, string[], boolean][] = [
            ["csp.unsafeHashesAttributes", contexts, contexts.length > 0],
            ["csp.unsafeHashesNoHash", contexts, note?.noHash ?? false],
            ["csp.unsafeHashesBroadInline", broad, broad.length > 0],
          ];
          for (const [key, labels, present] of expected) {
            assert.notEqual(t(key), key);
            const text = t(key).replace("{contexts}", labels.map(t).join(", "));
            assert.equal(
              row.value.split("\n").includes(text),
              present,
              `${c.input}: ${name}: ${key}`,
            );
          }
        }
      }
      const prefix = t("csp.unsafeHashesAttributes").split("{contexts}")[0]!;
      assert.ok(prefix);
      assert.equal(
        rows.flatMap((r) => r.value.split("\n")).filter((line) => line.startsWith(prefix)).length,
        Object.keys(c.notes).length * 2,
      );
    }
    for (const list of [
      "limit",
      "unsupported",
      { policies: [] },
      {
        policies: [
          {
            directives: { "script-src": ["value.otherExpressions", "value.cspHash"] },
            otherDirectives: false,
            hostSources: {},
            duplicateDirectives: {},
          },
        ],
      },
    ]) {
      const inventory: unknown = { enforced: list };
      assert.ok(isCspInventory(inventory));
      assert.ok(cspRows(inventory, t).every((r) => !r.value.includes(t("value.cspUnsafeHashes"))));
    }
    const full = {
      enforced: {
        policies: Array.from({ length: 32 }, () => ({
          directives: {
            "default-src": [
              "value.cspSelf",
              "value.cspInline",
              "value.cspUnsafeHashes",
              "value.cspHash",
            ],
          },
          otherDirectives: false,
          hostSources: {},
          duplicateDirectives: {},
        })),
      },
    };
    assert.ok(isCspInventory(full));
    full.enforced.policies[0]!.directives["default-src"].push("value.cspStrictDynamic");
    assert.equal(isCspInventory(full), false);
    for (const values of [
      ["value.cspUnsafeHashes", "value.cspUnsafeHashes"],
      ["value.cspUnsafeHashesFuture"],
    ]) {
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
  }
});
