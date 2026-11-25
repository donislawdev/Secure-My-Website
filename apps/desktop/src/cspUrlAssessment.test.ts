import assert from "node:assert/strict";
import { test } from "node:test";
import { cspDetails, cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-url-assessments.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

test("CSP URL assessments preserve source selection and policy boundaries in saved reports", () => {
  const policies = cases.map((c) => ({
    directives: c.directives,
    otherDirectives: c.otherDirectives ?? false,
    hostSources: c.hostSources ?? {},
    duplicateDirectives: {},
  }));
  const inventory: unknown = JSON.parse(
    JSON.stringify({
      enforced: { policies },
      reportOnly: { policies: [...policies].reverse() },
    }),
  );
  assert.ok(isCspInventory(inventory));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const details = cspDetails(inventory, t);
    const rows = cspRows(inventory, t);
    for (const mode of details.modes) {
      cases.forEach((c, index) => {
        const policy =
          mode.policies[mode.key === "value.enforcement" ? index : cases.length - index - 1]!;
        for (const kind of ["object", "base", "form"] as const) {
          const [name, assessment] = c[kind];
          assert.notEqual(t(assessment!), assessment);
          const label = t(`csp.${kind}Assessment`).replace("{policy}", policy.label);
          const row = policy.facts.find((r) => r.label === label);
          assert.ok(row, `${c.input}: ${kind}`);
          const expected =
            name === null
              ? t(assessment!)
              : t("csp.urlSelected")
                  .replace("{assessment}", t(assessment!))
                  .replace("{name}", name!);
          assert.equal(
            row.value,
            expected + (mode.key === "value.reportOnly" ? "\n" + t("csp.reportOnlyNotice") : ""),
            c.input,
          );
          assert.ok(rows.some((r) => r.label === row.label && r.value === row.value));
        }
      });
    }
    assert.ok(details.scope.some((r) => r.value === t("csp.urlScope")));
  }
});

test("CSP URL assessments do not invent restrictions for unavailable data", () => {
  for (const list of ["limit", "unsupported", { policies: [] }]) {
    const inventory = { enforced: list };
    assert.ok(isCspInventory(inventory));
    assert.equal(cspRows(inventory, (key) => key).length, 1);
  }
  const policy = {
    directives: { "default-src": ["value.cspNone"] },
    otherDirectives: false,
    hostSources: {},
    duplicateDirectives: {},
  };
  const policies = Array.from({ length: 32 }, () => policy);
  const inventory = { enforced: { policies }, reportOnly: { policies } };
  assert.ok(isCspInventory(inventory));
  const details = cspDetails(inventory, (key) => key);
  assert.equal(details.modes.flatMap((m) => m.policies).length, 64);
  assert.ok(
    details.modes.every((m) =>
      m.policies.every((p) =>
        ["csp.baseMissing", "csp.formMissing"].every((key) =>
          p.facts.some((r) => r.value.startsWith(key)),
        ),
      ),
    ),
  );
  const rows = cspRows(inventory, (key) => key);
  assert.equal(new Set(rows.map((r) => r.key)).size, rows.length);
});
