import assert from "node:assert/strict";
import { test } from "node:test";
import { cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-none-notes.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

test("CSP none explanations use saved categories within each directive and policy", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    for (const c of cases) {
      const policy = {
        directives: { "script-src": c.values, "img-src": ["value.cspNone"] },
        otherDirectives: false,
        hostSources: c.values.includes("value.cspHosts")
          ? { "script-src": [{ source: "https://example.test", pathOmitted: true }] }
          : {},
        duplicateDirectives: {},
      };
      const inventory: unknown = JSON.parse(
        JSON.stringify({
          enforced: {
            policies: [
              policy,
              {
                directives: { "script-src": ["value.cspNone"] },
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
        const value = rows.find((r) => r.key === `${mode}.0.script-src`)!.value;
        for (const key of ["csp.noneMixed", "csp.noneUnrecognized"]) {
          assert.notEqual(t(key), key);
          assert.equal(value.includes(t(key)), c.note === key, `${c.input}: ${key}`);
        }
      }
      for (const key of ["value.enforcement.0.img-src", "value.enforcement.1.script-src"]) {
        const value = rows.find((r) => r.key === key)!.value;
        assert.ok(
          !value.includes(t("csp.noneMixed")) && !value.includes(t("csp.noneUnrecognized")),
        );
      }
      assert.ok(!JSON.stringify(rows).includes("private-canary"));
    }
    for (const list of ["limit", "unsupported", { policies: [] }]) {
      const inventory: unknown = { enforced: list };
      assert.ok(isCspInventory(inventory));
      assert.ok(cspRows(inventory, t).every((r) => !r.value.includes(t("csp.noneMixed"))));
    }
  }
});
