import assert from "node:assert/strict";
import { test } from "node:test";
import { cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-inline-notes.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

interface InlineCase {
  input: string;
  directives: Record<string, string[]>;
  notes: Record<string, string[]>;
  attributes: string[];
}

test("CSP inline explanations follow the selected list without merging permissions", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const prefix = t("csp.inlineOverride").split("{contexts}")[0]!;
    assert.notEqual(prefix, "csp.inlineOverride");
    for (const c of cases as InlineCase[]) {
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
                directives: { "script-src": ["value.cspInline"] },
                otherDirectives: false,
                hostSources: {},
                duplicateDirectives: {},
              },
            ],
          },
          reportOnly: { policies: [policy] },
        }),
      );
      assert.ok(isCspInventory(inventory));
      const rows = cspRows(inventory, t);
      for (const mode of ["value.enforcement", "value.reportOnly"]) {
        for (const name of Object.keys(c.directives)) {
          const row = rows.find((r) => r.key === `${mode}.0.${name}`)!;
          const labels = c.notes[name];
          const expected = labels
            ? t("csp.inlineOverride").replace("{contexts}", labels.map(t).join(", "))
            : undefined;
          const lines = row.value.split("\n");
          assert.equal(
            lines.some((line) => line.startsWith(prefix)),
            !!labels,
            c.input,
          );
          if (expected) assert.ok(lines.includes(expected), `${c.input}: ${name}`);
          assert.equal(
            lines.includes(t("csp.inlineAttributes")),
            c.attributes.includes(name),
            c.input,
          );
        }
      }
      const isolated = rows.find((r) => r.key === "value.enforcement.1.script-src")!.value;
      assert.ok(!isolated.includes(prefix));
      assert.ok(!JSON.stringify(rows).includes("private-canary"));
    }
    for (const list of ["limit", "unsupported", { policies: [] }]) {
      const inventory: unknown = { enforced: list };
      assert.ok(isCspInventory(inventory));
      assert.ok(cspRows(inventory, t).every((r) => !r.value.includes(prefix)));
    }
    const isolated = {
      enforced: {
        policies: [
          {
            directives: { "script-src": ["value.cspInline"] },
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
    assert.ok(isCspInventory(isolated));
    assert.ok(cspRows(isolated, t).every((r) => !r.value.includes(prefix)));
  }
});
