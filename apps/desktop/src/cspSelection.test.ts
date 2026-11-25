import assert from "node:assert/strict";
import { test } from "node:test";
import { cspRows, isCspInventory, type CspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-source-selection.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const contexts = [
  ["scripts", "script-src-elem"],
  ["handlers", "script-src-attr"],
  ["styles", "style-src-elem"],
  ["styleAttributes", "style-src-attr"],
  ["images", "img-src"],
  ["connections", "connect-src"],
  ["fonts", "font-src"],
  ["media", "media-src"],
  ["objects", "object-src"],
  ["manifests", "manifest-src"],
  ["frames", "frame-src"],
  ["workers", "worker-src"],
  ["compilation", "script-src"],
  ["base", "base-uri"],
  ["forms", "form-action"],
] as const;

test("CSP source selection uses the first present directive in each independent policy", () => {
  const policies = cases.map((c) => ({
    directives: c.directives,
    otherDirectives: false,
    hostSources: {},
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
    const rows = cspRows(inventory, t);
    assert.equal(new Set(rows.map((r) => r.key)).size, rows.length);
    for (const [mode, reverse] of [
      ["value.enforcement", false],
      ["value.reportOnly", true],
    ] as const) {
      cases.forEach((c, i) => {
        const label = t("csp.policy")
          .replace("{mode}", t(mode))
          .replace("{number}", String(reverse ? cases.length - i : i + 1));
        assert.equal(c.expected.length, contexts.length);
        contexts.forEach(([context, primary], j) => {
          const expected = c.expected[j];
          const expectedLabel =
            expected === null
              ? t("csp.sourceAbsent").replace("{policy}", label)
              : `${label} · ${expected}`;
          const prefix =
            expected === null
              ? ""
              : t(expected === primary ? "csp.sourceDirect" : "csp.sourceFallback").replace(
                  "{contexts}",
                  "",
                );
          const matches = rows.filter(
            (r) =>
              r.label === expectedLabel &&
              r.value.split("\n").some(
                (line) =>
                  line.startsWith(prefix) &&
                  line
                    .slice(prefix.length)
                    .split(", ")
                    .includes(t(`csp.context.${context}`)),
              ),
          );
          assert.equal(matches.length, 1, `${c.name}: ${context}`);
        });
      });
    }
  }
});

test("CSP source selection leaves unknown and empty inventory states explicit", () => {
  for (const list of ["limit", "unsupported", { policies: [] }] as const) {
    const inventory = { enforced: list } as CspInventory;
    assert.ok(isCspInventory(inventory));
    const rows = cspRows(inventory, (key) => (en as Record<string, string>)[key] ?? key);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]!.key, "value.enforcement");
  }
  assert.deepEqual(
    cspRows({}, (key) => key),
    [],
  );
});
