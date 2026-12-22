import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import cases from "../../../crates/header-audit/tests/fixtures/isolation-policies.json" with { type: "json" };
import { isIsolationPolicies, isolationHeaders, type IsolationPolicies } from "./isolation.ts";
import { evidenceNote } from "./checks.ts";
import { isObservedSettings, settingRows, settingState } from "./observedSettings.ts";

const dictionaries = [en, pl] as Record<string, string>[];
const empty = { facts: [], hsts: null, nosniff: null, framing: null };
const nothing: IsolationPolicies = {
  opener: "missing",
  openerReportOnly: "missing",
  embedder: "missing",
  embedderReportOnly: "missing",
  resource: "missing",
  secureContext: true,
};

test("isolation policies open in the same shapes the Rust reader accepts", () => {
  // The Rust rule tests and import contract read the same file.
  assert.ok(cases.filter((c) => !c.valid).length >= 16);
  for (const c of cases) {
    assert.equal(isIsolationPolicies(c.isolation), c.valid, c.name);
    assert.equal(isObservedSettings({ ...empty, isolation: c.isolation }), c.valid, c.name);
  }
  assert.ok(isObservedSettings(empty));
  assert.ok(isObservedSettings({ ...empty, isolation: null }));
});

test("rows name each header with what its value does in both languages", () => {
  const policies: IsolationPolicies = {
    opener: { value: "same-origin" },
    openerReportOnly: "unrecognized",
    embedder: "missing",
    embedderReportOnly: { value: "unsafe-none" },
    resource: { value: "same-site" },
    secureContext: false,
  };
  for (const dictionary of dictionaries) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return dictionary[key]!;
    };
    // Same lines as the Rust rows test for the same declarations.
    assert.deepEqual(
      settingRows("isolation", { ...empty, isolation: policies }, t).map((row) => [
        row.label,
        row.value,
      ]),
      [
        [
          "Cross-Origin-Opener-Policy",
          [t("isolation.opener.sameOrigin"), t("isolation.insecure")].join("\n"),
        ],
        [
          "Cross-Origin-Opener-Policy-Report-Only",
          [t("isolation.reportOnly"), t("isolation.unrecognized")].join("\n"),
        ],
        ["Cross-Origin-Embedder-Policy", t("isolation.embedder.missing")],
        [
          "Cross-Origin-Embedder-Policy-Report-Only",
          [t("isolation.reportOnly"), t("isolation.embedder.unsafeNone")].join("\n"),
        ],
        ["Cross-Origin-Resource-Policy", t("isolation.resource.sameSite")],
      ],
    );
    // Report-Only rows appear only when sent, and HTTPS keeps the policies.
    assert.deepEqual(
      settingRows("isolation", { ...empty, isolation: nothing }, t).map((row) => row.label),
      [
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Resource-Policy",
      ],
    );
    // Every value of every header has its own line.
    for (const header of isolationHeaders)
      for (const value of header.values) {
        const rows = settingRows(
          "isolation",
          { ...empty, isolation: { ...nothing, [header.field]: { value } } },
          t,
        );
        assert.ok(
          rows.some((row) => row.label === header.name),
          `${header.name} ${value}`,
        );
      }
  }
  assert.deepEqual(
    settingRows("isolation", empty, (key) => key),
    [],
  );
});

test("each result has a summary, an explanation, guidance and a setting state", () => {
  const finding = {
    id: "isolation",
    status: "info" as const,
    titleKey: "check.isolation",
    detailKey: "detail.isolationOpenerDefault",
    guidanceKey: "guidance.isolationOpenerDefault",
  };
  assert.equal(evidenceNote("isolation", 0), "isolation.scope");
  assert.equal(settingState(finding, empty), "state.unknown");
  assert.equal(settingState(finding, { ...empty, isolation: nothing }), "state.absent");
  assert.equal(
    settingState(finding, {
      ...empty,
      isolation: { ...nothing, resource: { value: "same-site" } },
    }),
    "state.present",
  );
  for (const [detail, guidance, state] of [
    ["detail.isolationIgnored", "guidance.isolationIgnored", "state.invalid"],
    ["detail.isolationIsolated", "guidance.isolationOpener", "state.absent"],
    ["detail.isolationOpener", "guidance.isolationOpener", "state.absent"],
    ["detail.isolationOpenerDefault", "guidance.isolationOpenerDefault", "state.absent"],
    ["detail.isolationResource", "guidance.isolationResource", "state.absent"],
    ["detail.isolationResourceOpen", "guidance.isolationResourceOpen", "state.absent"],
    ["detail.isolationTypeUncertain", "guidance.contentType", "state.unknown"],
    ["detail.isolationNoDocument", "guidance.noDocument", "state.skipped"],
  ] as const) {
    for (const dictionary of dictionaries)
      for (const key of [
        detail,
        guidance,
        detail.replace("detail.", "observed."),
        "check.isolation",
      ])
        assert.ok(Object.hasOwn(dictionary, key), key);
    assert.equal(
      settingState({ ...finding, detailKey: detail }, { ...empty, isolation: nothing }),
      state,
      detail,
    );
  }
});
