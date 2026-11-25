import assert from "node:assert/strict";
import { test } from "node:test";
import { cspDetails, cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-upgrade.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const name = "upgrade-insecure-requests";
const policy = (value: string) => ({
  directives: { [name]: [value] },
  otherDirectives: false,
  hostSources: {},
  duplicateDirectives: {},
});

test("CSP upgrades distinguish declaration, unexpected arguments and ignored Report-Only", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const p = {
        ...policy(c.value),
        duplicateDirectives: c.duplicates ? { [name]: c.duplicates } : {},
      };
      const inventory: unknown = JSON.parse(
        JSON.stringify({ enforced: { policies: [p] }, reportOnly: { policies: [p] } }),
      );
      assert.ok(isCspInventory(inventory), c.input);
      const details = cspDetails(inventory, t);
      const enforced = details.modes[0]!.policies[0]!.directives[0]!;
      const reported = details.modes[1]!.policies[0]!.directives[0]!;
      assert.deepEqual(enforced.sources, [t(c.value)]);
      assert.deepEqual(enforced.uses, [
        t(c.value === "value.cspUpgrade" ? "csp.upgradeRequested" : "csp.upgradeReview"),
      ]);
      assert.deepEqual(reported.uses, [t("csp.upgradeIgnored")]);
      for (const d of [enforced, reported]) {
        assert.ok(d.explanations.includes(t("csp.upgradeScope")));
        assert.equal(
          d.explanations.includes(t("csp.upgradeArguments")),
          c.value === "value.cspUpgradeArguments",
        );
        assert.ok(cspRows(inventory, t).some((r) => r.value === d.row.value));
        assert.ok(!d.row.value.includes(t("csp.noneMixed")));
      }
      assert.ok(enforced.explanations.includes(t("csp.upgradeTransport")));
      assert.ok(!reported.explanations.includes(t("csp.upgradeTransport")));
    }
  }
});

test("CSP upgrade imports reject cross-kind values without inventing missing declarations", () => {
  const inventory = (values: string[]) => ({
    enforced: { policies: [{ ...policy(""), directives: { [name]: values } }] },
  });
  const valid = inventory(["value.cspUpgrade"]);
  assert.ok(isCspInventory(valid));
  const bad = structuredClone(valid);
  bad.enforced.policies[0]!.directives[name] = ["value.cspSelf"];
  assert.equal(isCspInventory(bad), false);
  assert.equal(
    isCspInventory({
      enforced: {
        policies: [
          {
            ...policy("value.cspUpgrade"),
            hostSources: { [name]: [{ source: "secret.example.test", pathOmitted: false }] },
          },
        ],
      },
    }),
    false,
  );
  for (const values of [
    [],
    ["value.emptyList"],
    ["value.cspUpgrade", "value.cspUpgradeArguments"],
    ["value.cspUpgrade", "value.cspUpgrade"],
    ["value.future"],
  ])
    assert.equal(isCspInventory(inventory(values)), false);
  for (const other of ["default-src", "sandbox"])
    assert.equal(
      isCspInventory({
        enforced: {
          policies: [
            {
              directives: { [other]: ["value.cspUpgrade"] },
              otherDirectives: false,
              hostSources: {},
              duplicateDirectives: {},
            },
          ],
        },
      }),
      false,
    );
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
    assert.ok(cspRows(old, (k) => k).every((r) => !r.key.endsWith(`.${name}`)));
  }
  const full = {
    enforced: {
      policies: Array.from({ length: 32 }, () => ({
        directives: {
          [name]: ["value.cspUpgrade"],
          "default-src": ["value.cspNone"],
          "script-src": ["value.cspSelf"],
          "object-src": ["value.cspNone"],
        },
        otherDirectives: false,
        hostSources: {},
        duplicateDirectives: {},
      })),
    },
  };
  assert.ok(isCspInventory(full));
  full.enforced.policies[0]!.directives["script-src"].push("value.httpsScheme");
  assert.equal(isCspInventory(full), false);
});
