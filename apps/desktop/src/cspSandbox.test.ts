import assert from "node:assert/strict";
import { test } from "node:test";
import { cspDetails, cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-sandbox.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import tokens from "../../../resources/csp-sandbox-tokens.json" with { type: "json" };

test("Sandbox token labels preserve the declared keyword in both languages", () => {
  assert.equal(tokens.length, 13);
  assert.equal(new Set(tokens.map((t) => t.token)).size, 13);
  assert.equal(new Set(tokens.map((t) => t.key)).size, 13);
  for (const dictionary of [en, pl]) {
    for (const token of tokens) {
      assert.equal((dictionary as Record<string, string>)[token.key], token.token);
      assert.ok((dictionary as Record<string, string>)[token.noteKey]);
    }
  }
});

test("CSP sandbox distinguishes declared exceptions, restrictions and ignored Report-Only", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string): string => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const policy = {
        directives: { sandbox: c.values },
        otherDirectives: false,
        duplicateDirectives: c.duplicates ? { sandbox: c.duplicates } : {},
        hostSources: {},
      };
      const inventory: unknown = JSON.parse(
        JSON.stringify({ enforced: { policies: [policy] }, reportOnly: { policies: [policy] } }),
      );
      assert.ok(isCspInventory(inventory), c.input);
      const details = cspDetails(inventory, t);
      const enforced = details.modes[0]!.policies[0]!.directives[0]!;
      const reported = details.modes[1]!.policies[0]!.directives[0]!;
      assert.deepEqual(enforced.sources, c.values.map(t));
      assert.deepEqual(reported.sources, enforced.sources);
      assert.deepEqual(reported.uses, [t("csp.sandboxIgnored")]);
      assert.ok(!reported.row.value.includes(t("csp.sandboxScriptsRestricted")));
      if (c.unknown) {
        assert.deepEqual(enforced.uses, [t("csp.sandboxUnknown")]);
      } else {
        for (const [property, key] of [
          ["scripts", "Scripts"],
          ["forms", "Forms"],
          ["origin", "Origin"],
          ["popups", "Popups"],
          ["downloads", "Downloads"],
        ] as const) {
          assert.ok(
            enforced.uses.includes(
              t(`csp.sandbox${key}${c[property] ? "Exception" : "Restricted"}`),
            ),
            c.input,
          );
        }
        assert.ok(enforced.uses.includes(t(`csp.sandboxNavigation.${c.navigation}`)));
      }
      const rows = cspRows(inventory, t);
      assert.ok(rows.some((r) => r.value === reported.row.value));
      assert.ok(enforced.explanations.includes(t("csp.sandboxScope")));
    }
  }
});

test("CSP sandbox import rejects cross-kind categories and keeps missing observations unknown", () => {
  const inventory = (name: string, values: string[]) => ({
    enforced: {
      policies: [
        {
          directives: { [name]: values },
          otherDirectives: false,
          hostSources: {},
          duplicateDirectives: {},
        },
      ],
    },
  });
  for (const [name, values] of [
    ["sandbox", ["value.cspSelf"]],
    ["sandbox", ["value.emptyList"]],
    ["sandbox", ["value.sandboxScripts", "value.sandboxScripts"]],
    ["sandbox", ["value.sandboxAllRestrictions", "value.sandboxScripts"]],
    ["sandbox", ["value.sandboxFuture"]],
    ["script-src", ["value.sandboxScripts"]],
  ] as [string, string[]][])
    assert.equal(isCspInventory(inventory(name, values)), false);
  const valid = inventory("sandbox", ["value.sandboxScripts"]);
  assert.ok(isCspInventory(valid));
  // The same fixture must fail when a source-list category replaces the exception.
  const bad = structuredClone(valid);
  bad.enforced.policies[0]!.directives.sandbox = ["value.cspSelf"];
  assert.equal(isCspInventory(bad), false);
  const withoutSandbox = inventory("default-src", ["value.cspNone"]);
  assert.ok(isCspInventory(withoutSandbox));
  const t = (key: string) => (en as Record<string, string>)[key] ?? key;
  assert.ok(cspRows(withoutSandbox, t).every((r) => !r.key.endsWith(".sandbox")));
  const full = {
    enforced: {
      policies: Array.from({ length: 32 }, () => ({
        directives: {
          sandbox: [
            "value.sandboxForms",
            "value.sandboxScripts",
            "value.sandboxPopups",
            "value.sandboxDownloads",
          ],
        },
        otherDirectives: false,
        hostSources: {},
        duplicateDirectives: {},
      })),
    },
  };
  assert.ok(isCspInventory(full));
  full.enforced.policies[0]!.directives.sandbox.push("value.sandboxSameOrigin");
  assert.equal(isCspInventory(full), false);
});
