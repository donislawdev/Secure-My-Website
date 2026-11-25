import assert from "node:assert/strict";
import { test } from "node:test";
import { cspDetails, cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-trusted-policies.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const policy = (values: string[], names: string[] = []) => ({
  directives: { "trusted-types": values },
  otherDirectives: false,
  ...(names.length ? { trustedTypesPolicyNames: names } : {}),
  hostSources: {},
  duplicateDirectives: {},
});

test("Trusted policy details retain names and distinguish creation rules in each mode", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const p = {
        ...policy(c.values, c.names),
        duplicateDirectives: c.duplicates ? { "trusted-types": c.duplicates } : {},
      };
      const inventory: unknown = JSON.parse(
        JSON.stringify({ enforced: { policies: [p] }, reportOnly: { policies: [p] } }),
      );
      assert.ok(isCspInventory(inventory), c.input);
      const details = cspDetails(inventory, t);
      for (const [index, mode] of ["enforced", "reportOnly"].entries()) {
        const d = details.modes[index]!.policies[0]!.directives[0]!;
        assert.ok(d.uses.includes(t(c.summary)));
        assert.equal(d.uses.includes(t("csp.policyReportOnly")), mode === "reportOnly");
        for (const name of c.names)
          assert.ok(d.sources.includes(t("csp.policyName").replace("{name}", name)));
        assert.equal(
          d.explanations.includes(t("csp.policyNoneMixed")),
          c.values.includes("value.cspPolicyNone") && c.values.length > 1,
        );
        assert.equal(
          d.explanations.includes(t("csp.policyDefault")),
          c.names.includes("default") || c.values.includes("value.cspPolicyWildcard"),
        );
        assert.ok(d.explanations.includes(t("csp.policyScope")));
        assert.ok(cspRows(inventory, t).some((r) => r.value === d.row.value));
        assert.ok(!d.row.value.includes("secret"));
      }
    }
  }
});

test("Trusted policy imports reject inconsistent names and enforce the shared name budget", () => {
  const wrap = (p: unknown) => ({ enforced: { policies: [p] } });
  const good = wrap(policy(["value.cspPolicyNames"], ["App", "app"]));
  assert.ok(isCspInventory(good));
  const bad = structuredClone(good) as { enforced: { policies: Record<string, unknown>[] } };
  bad.enforced.policies[0]!.trustedTypesPolicyNames = ["App", "App"];
  assert.equal(isCspInventory(bad), false);
  for (const names of [
    [],
    null,
    "App",
    [""],
    ["x y"],
    ["*"],
    ["'none'"],
    ["<script>"],
    ["\u{e9}"],
    ["a".repeat(2049)],
  ])
    assert.equal(
      isCspInventory(wrap({ ...policy(["value.cspPolicyNames"]), trustedTypesPolicyNames: names })),
      false,
    );
  for (const values of [
    [],
    ["value.cspPolicyEmpty", "value.cspPolicyNames"],
    ["value.cspPolicyNames", "value.cspPolicyNames"],
    ["value.cspSelf"],
    ["value.cspTrustedTypesScript"],
  ])
    assert.equal(isCspInventory(wrap(policy(values, ["App"]))), false);
  assert.equal(isCspInventory(wrap(policy(["value.cspPolicyNames"]))), false);
  assert.equal(isCspInventory(wrap(policy(["value.cspPolicyWildcard"], ["App"]))), false);
  assert.equal(
    isCspInventory(
      wrap({
        directives: { "default-src": ["value.cspNone"] },
        otherDirectives: false,
        trustedTypesPolicyNames: ["App"],
        hostSources: {},
        duplicateDirectives: {},
      }),
    ),
    false,
  );
  assert.equal(
    isCspInventory(
      wrap({
        ...policy(["value.cspPolicyNames"], ["App"]),
        hostSources: { "trusted-types": [{ source: "example.test", pathOmitted: false }] },
      }),
    ),
    false,
  );
  const full = Array.from({ length: 32 }, () =>
    policy(["value.cspPolicyNames"], ["a".repeat(32), "B".repeat(32)]),
  );
  assert.ok(isCspInventory({ enforced: { policies: full }, reportOnly: { policies: full } }));
  const count = structuredClone(full);
  for (const p of count) p.trustedTypesPolicyNames = ["a", "B"];
  count[0]!.trustedTypesPolicyNames!.push("extra");
  assert.equal(isCspInventory({ enforced: { policies: count } }), false);
  const bytes = structuredClone(full);
  bytes[0]!.trustedTypesPolicyNames![0] += "a";
  assert.equal(isCspInventory({ enforced: { policies: bytes } }), false);
  for (const list of [
    "limit",
    "unsupported",
    { policies: [] },
    {
      policies: [
        {
          directives: { "default-src": ["value.cspNone"] },
          otherDirectives: true,
          hostSources: {},
          duplicateDirectives: {},
        },
      ],
    },
  ]) {
    const old = { enforced: list };
    assert.ok(isCspInventory(old));
    assert.ok(cspRows(old, (k) => k).every((r) => !r.key.endsWith(".trusted-types")));
  }
});
