import assert from "node:assert/strict";
import { test } from "node:test";
import { cspDetails, cspRows, isCspInventory, type CspInventory } from "./cspSettings.ts";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

test("CSP table separates declarations, selection and explanations without losing saved details", () => {
  const inventory: CspInventory = {
    enforced: {
      policies: [
        {
          directives: {
            "default-src": ["value.cspNone"],
            "script-src": [
              "value.cspInline",
              "value.cspNonce",
              "value.cspWasmEval",
              "value.cspHosts",
            ],
            "script-src-elem": ["value.emptyList"],
            "frame-ancestors": ["value.cspSelf"],
          },
          hostSources: {
            "script-src": [{ source: "https://cdn.example.test:8443", pathOmitted: true }],
          },
          duplicateDirectives: { "script-src": 2 },
          otherDirectives: true,
        },
      ],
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
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const saved = JSON.stringify(inventory);
    const reopened: unknown = JSON.parse(saved);
    assert.ok(isCspInventory(reopened));
    const details = cspDetails(reopened, t);
    assert.equal(details.modes.length, 2);
    const enforced = details.modes[0]!.policies[0]!;
    const script = enforced.directives.find((d) => d.name === "script-src")!;
    assert.deepEqual(script.sources, [
      t("value.cspInline"),
      t("value.cspNonce"),
      t("value.cspWasmEval"),
      t("csp.hostPathOmitted").replace("{source}", "https://cdn.example.test:8443"),
    ]);
    assert.ok(
      script.uses.includes(
        t("csp.sourceDirect").replace("{contexts}", t("csp.context.compilation")),
      ),
    );
    assert.ok(script.uses.every((use) => !use.includes(t("csp.context.scripts"))));
    assert.ok(script.explanations.includes(t("csp.evalWasm")));
    assert.ok(!script.explanations.includes(t("csp.evalBroad")));
    const element = enforced.directives.find((d) => d.name === "script-src-elem")!;
    assert.deepEqual(element.sources, [t("value.emptyList")]);
    assert.deepEqual(element.uses, [
      t("csp.sourceDirect").replace("{contexts}", t("csp.context.scripts")),
    ]);
    assert.deepEqual(element.explanations, []);
    assert.deepEqual(enforced.directives.find((d) => d.name === "frame-ancestors")!.uses, []);
    const reported = details.modes[1]!.policies[0]!;
    assert.deepEqual(reported.directives[0]!.sources, [t("value.cspEval")]);
    assert.ok(reported.directives[0]!.explanations.includes(t("csp.evalBroad")));
    assert.ok(reported.facts.some((f) => f.value === t("csp.duplicatesNone")));
    assert.ok(enforced.facts.some((f) => f.value === t("csp.otherDirectives")));
    assert.ok(enforced.facts.some((f) => f.value === "script-src: 2"));
    assert.equal(details.scope.length, 4);
    assert.deepEqual(cspRows(reopened, t), [
      ...details.modes.flatMap((mode) =>
        mode.policies.flatMap((policy) => [
          ...policy.directives.map((directive) => directive.row),
          ...policy.facts,
        ]),
      ),
      ...details.scope,
    ]);
    assert.equal(JSON.stringify(reopened), saved);
  }
});

test("CSP table keeps unavailable, empty, other-only and maximum saved policies explicit", () => {
  const t = (key: string) => (en as Record<string, string>)[key] ?? key;
  for (const state of ["limit" as const, "unsupported" as const, { policies: [] }]) {
    const inventory: CspInventory = { enforced: state, reportOnly: "limit" };
    const details = cspDetails(inventory, t);
    assert.equal(details.modes.length, 2);
    assert.equal(
      details.modes[0]!.message,
      t(typeof state === "string" ? `csp.${state}` : "csp.empty"),
    );
    assert.deepEqual(details.modes[0]!.policies, []);
    assert.deepEqual(details.scope, []);
  }
  const otherOnly = cspDetails(
    {
      reportOnly: {
        policies: [
          { directives: {}, otherDirectives: true, hostSources: {}, duplicateDirectives: {} },
        ],
      },
    },
    t,
  );
  assert.equal(otherOnly.modes.length, 1);
  assert.equal(otherOnly.modes[0]!.key, "value.reportOnly");
  assert.deepEqual(otherOnly.modes[0]!.policies[0]!.directives, []);
  assert.ok(
    otherOnly.modes[0]!.policies[0]!.facts.some((f) => f.value === t("csp.otherDirectives")),
  );
  const policy = {
    directives: {
      "default-src": [
        "value.cspEval",
        "value.cspWasmEval",
        "value.cspUnsafeHashes",
        "value.cspStrictDynamic",
      ],
    },
    otherDirectives: false,
    hostSources: {},
    duplicateDirectives: {},
  };
  const policies = Array.from({ length: 32 }, () => policy);
  const inventory: CspInventory = { enforced: { policies }, reportOnly: { policies } };
  assert.ok(isCspInventory(inventory));
  const details = cspDetails(inventory, t);
  const all = details.modes.flatMap((mode) => mode.policies);
  assert.equal(all.length, 64);
  assert.equal(new Set(all.map((p) => p.key)).size, 64);
  assert.ok(all.every((p) => p.directives[0]!.explanations.includes(t("csp.evalWasmRedundant"))));
  assert.equal(isCspInventory({ enforced: { policies: [...policies, policy] } }), false);
});
