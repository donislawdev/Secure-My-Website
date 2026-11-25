import assert from "node:assert/strict";
import { test } from "node:test";
import { cspDetails, cspRows, isCspInventory } from "./cspSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/csp-trusted-types.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const name = "require-trusted-types-for";
const policy = (values: string[]) => ({
  directives: { [name]: values },
  otherDirectives: false,
  hostSources: {},
  duplicateDirectives: {},
});

test("Trusted Types details distinguish recognized groups, errors and Report-Only", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const p = {
        ...policy(c.values),
        duplicateDirectives: c.duplicates ? { [name]: c.duplicates } : {},
      };
      const inventory: unknown = JSON.parse(
        JSON.stringify({ enforced: { policies: [p] }, reportOnly: { policies: [p] } }),
      );
      assert.ok(isCspInventory(inventory), c.input);
      const details = cspDetails(inventory, t);
      const script = c.values.includes("value.cspTrustedTypesScript");
      for (const [index, expected] of [
        "csp.trustedTypesRequired",
        "csp.trustedTypesReported",
      ].entries()) {
        const d = details.modes[index]!.policies[0]!.directives[0]!;
        assert.deepEqual(d.sources, c.values.map(t));
        assert.deepEqual(d.uses, [t(script ? expected : "csp.trustedTypesNoGroup")]);
        assert.equal(
          d.explanations.includes(t("csp.trustedTypesOther")),
          c.values.includes("value.cspTrustedTypesOther"),
        );
        assert.equal(d.explanations.includes(t("csp.trustedTypesInput")), script);
        assert.ok(d.explanations.includes(t("csp.trustedTypesScope")));
        assert.ok(d.explanations.includes(t("csp.trustedTypesSeparate")));
        assert.ok(!d.row.value.includes(t("csp.noneMixed")));
        assert.ok(cspRows(inventory, t).some((r) => r.value === d.row.value));
      }
    }
  }
});

test("Trusted Types imports reject impossible categories and retain limits and missing data", () => {
  const inventory = (values: string[]) => ({ enforced: { policies: [policy(values)] } });
  const good = inventory(["value.cspTrustedTypesScript"]);
  assert.ok(isCspInventory(good));
  const bad = structuredClone(good);
  bad.enforced.policies[0]!.directives[name] = ["value.cspSelf"];
  assert.equal(isCspInventory(bad), false);
  for (const values of [
    [],
    ["value.emptyList"],
    ["value.cspTrustedTypesScript", "value.cspTrustedTypesScript"],
    ["value.cspTrustedTypesEmpty", "value.cspTrustedTypesOther"],
    ["value.cspTrustedTypesEmpty", "value.cspTrustedTypesScript"],
    ["value.future"],
    ["value.cspUpgrade"],
  ])
    assert.equal(isCspInventory(inventory(values)), false);
  for (const other of ["default-src", "sandbox", "upgrade-insecure-requests"])
    assert.equal(
      isCspInventory({
        enforced: {
          policies: [
            {
              directives: { [other]: ["value.cspTrustedTypesScript"] },
              otherDirectives: false,
              hostSources: {},
              duplicateDirectives: {},
            },
          ],
        },
      }),
      false,
    );
  assert.equal(
    isCspInventory({
      enforced: {
        policies: [
          {
            ...policy(["value.cspTrustedTypesScript"]),
            hostSources: { [name]: [{ source: "secret.example.test", pathOmitted: false }] },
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
          [name]: ["value.cspTrustedTypesScript", "value.cspTrustedTypesOther"],
          "default-src": ["value.cspNone"],
          "script-src": ["value.cspSelf"],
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
