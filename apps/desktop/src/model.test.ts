import assert from "node:assert/strict";
import { test } from "node:test";
import {
  checkIds,
  countFindingsByStatus,
  type Finding,
  isReport,
  isReportComparison,
} from "./model.ts";
import { observedSetting, settingRows, settingState } from "./observedSettings.ts";
import {
  hiddenPermissionFeatures,
  permissionPolicyTable,
  type PermissionPolicies,
} from "./permissionSettings.ts";
import permissionFeatures from "../../../resources/permission-features.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import cspHostCases from "../../../crates/header-audit/tests/fixtures/csp-host-sources.json" with { type: "json" };
import "./cspSelection.test.ts";
import "./corsMaxAge.test.ts";
import "./cspDuplicates.test.ts";
import "./cspNone.test.ts";
import "./cspInline.test.ts";
import "./cspStrictDynamic.test.ts";
import "./cspUnsafeHashes.test.ts";
import "./cspCompilation.test.ts";
import "./cspPresentation.test.ts";
import "./cspUrlAssessment.test.ts";
import "./cspSandbox.test.ts";
import "./cspUpgrade.test.ts";
import "./cspTrustedTypes.test.ts";
import "./cspTrustedPolicies.test.ts";
import "./corsExposure.test.ts";
import "./corsRequestNotes.test.ts";
import "./corsRequests.test.ts";
import "./viewConventions.test.ts";
import "./themeContrast.test.ts";
import "./cookies.test.ts";

test("Content-Type appears beside nosniff and survives report validation in both languages", () => {
  const finding: Finding = {
    id: "nosniff",
    status: "pass",
    titleKey: "check.nosniff",
    detailKey: "detail.nosniff",
    guidanceKey: "guidance.nosniff",
  };
  const settings = { hsts: null, framing: null, nosniff: null };
  const accepts = (contentType: unknown) =>
    isReport({ ...report(), settings: { ...settings, contentType } });
  for (const bad of [
    "other",
    1,
    {},
    { mediaType: 42 },
    ...[
      "TEXT/html",
      "text/html; x=private",
      "text/html\n",
      "a/b/c",
      "/html",
      "x/" + "x".repeat(254),
    ].map((mediaType) => ({ mediaType })),
  ])
    assert.equal(accepts(bad), false);
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key));
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const name of [
      "application/json",
      "application/vnd.example+json",
      "x/$&",
      "x/" + "x".repeat(253),
    ]) {
      const data = { ...settings, contentType: { mediaType: name } };
      assert.ok(accepts(data.contentType));
      assert.ok(observedSetting(finding, data, t).includes(name));
      assert.ok(observedSetting(finding, data, t).includes(t("observed.nosniff")));
      assert.equal(settingRows("nosniff", data, t)[0]?.value, name);
    }
    for (const [state, key] of [
      ["missing", "observed.absent"],
      ["repeated", "observed.repeated"],
      ["unsupported", "contentType.unsupported"],
      ["limited", "contentType.limited"],
    ] as const) {
      assert.ok(accepts(state));
      assert.equal(
        settingRows("nosniff", { ...settings, contentType: state }, t)[0]?.value,
        t(key),
      );
    }
    for (const contentType of [null, undefined]) {
      assert.ok(accepts(contentType));
      const legacy = contentType === null ? { ...settings, contentType } : settings;
      assert.deepEqual(settingRows("nosniff", legacy, t), []);
    }
  }
});

test("CSP host details validate saved projections and preserve policy scope in both languages", () => {
  const policy = (sources: unknown) => ({
    directives: { "img-src": ["value.cspHosts"] },
    otherDirectives: false,
    hostSources: { "img-src": sources },
  });
  const wrap = (p: unknown) => ({
    ...report(),
    settings: {
      hsts: null,
      nosniff: null,
      framing: null,
      facts: [],
      csp: { enforced: { policies: [p] } },
    },
  });
  const host = (source: string, pathOmitted = false) => ({ source, pathOmitted });
  for (const entry of cspHostCases) {
    const source = entry.source ?? entry.input;
    assert.equal(
      isReport(wrap(policy([host(source, entry.pathOmitted)]))),
      entry.source !== null,
      entry.input,
    );
  }
  for (const sources of [
    [],
    [host("https://UPPER.test")],
    [host("https://host.test/path")],
    [host("host.test"), host("host.test")],
    [{ source: "host.test" }],
    [{ source: "host.test", pathOmitted: "false" }],
  ]) {
    assert.equal(isReport(wrap(policy(sources))), false);
  }
  for (const bad of [
    { directives: { "img-src": ["value.cspHosts"] }, otherDirectives: false },
    {
      directives: { "img-src": ["value.cspSelf"] },
      hostSources: { "img-src": [host("host.test")] },
      otherDirectives: false,
    },
    { directives: { "img-src": ["value.cspSelf"] }, hostSources: null, otherDirectives: false },
    {
      directives: { "img-src": ["value.cspHosts"] },
      hostSources: { "report-uri": [host("host.test")] },
      otherDirectives: false,
    },
  ])
    assert.equal(isReport(wrap(bad)), false);
  for (const [count, accepted] of [
    [64, true],
    [65, false],
  ] as const)
    assert.equal(
      isReport(wrap(policy(Array.from({ length: count }, (_, i) => host(`h${i}.test`))))),
      accepted,
    );
  for (const [size, accepted] of [
    [2048, true],
    [2049, false],
  ] as const)
    assert.equal(isReport(wrap(policy([host("a".repeat(size))]))), accepted);
  const full = policy([host("a".repeat(2048))]);
  assert.equal(
    isReport({
      ...report(),
      settings: {
        hsts: null,
        nosniff: null,
        framing: null,
        facts: [],
        csp: { enforced: { policies: [full, policy([host("b")])] } },
      },
    }),
    false,
  );
  assert.equal(
    isReport({
      ...report(),
      settings: {
        facts: [],
        hsts: null,
        nosniff: null,
        framing: null,
        csp: { enforced: { policies: [full] }, reportOnly: { policies: [full] } },
      },
    }),
    true,
  );
  const settings = {
    hsts: null,
    framing: null,
    nosniff: null,
    csp: {
      enforced: {
        policies: [
          {
            directives: { "img-src": ["value.cspSelf", "value.cspHosts"] },
            otherDirectives: false,
            hostSources: { "img-src": [host("https://*.images.test:*", true)] },
          },
        ],
      },
      reportOnly: {
        policies: [
          {
            directives: { "img-src": ["value.cspHosts"] },
            otherDirectives: false,
            hostSources: { "img-src": [host("cdn.test")] },
          },
        ],
      },
    },
  };
  assert.ok(isReport({ ...report(), settings }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = settingRows("csp", settings, t).filter(
      (r) => r.key.endsWith(".img-src") || r.key === "csp.hostScope",
    );
    assert.equal(rows.length, 3);
    assert.equal(
      rows[0]!.value.split("\n")[0],
      "'self', " + t("csp.hostPathOmitted").replace("{source}", "https://*.images.test:*"),
    );
    assert.equal(rows[1]!.value.split("\n")[0], "cdn.test");
    assert.equal(rows[2]!.value, t("csp.hostScope"));
    assert.notEqual(rows[0]!.label, rows[1]!.label);
  }
});

test("CSP details keep repeated directive names separate across policies and modes", () => {
  const sample = report();
  const policy = (source: string) => ({
    directives: { "script-src": [source] },
    otherDirectives: false,
  });
  const settings = {
    hsts: null,
    framing: null,
    nosniff: null,
    csp: {
      enforced: { policies: [policy("value.cspSelf"), policy("value.cspNone")] },
      reportOnly: { policies: [policy("value.cspNonce")] },
    },
  };
  assert.ok(isReport({ ...sample, settings }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = settingRows("csp", settings, t).filter((r) => r.key.endsWith(".script-src"));
    assert.equal(new Set(rows.map((r) => r.key)).size, 3);
    assert.deepEqual(
      rows.map((r) => r.value.split("\n")[0]),
      ["'self'", "'none'", t("value.cspNonce")],
    );
    const finding = { ...sample.findings[2]!, status: "review" as const };
    assert.match(observedSetting(finding, settings, t), /2.*1/);
    const incomplete = {
      ...settings,
      csp: { enforced: settings.csp.enforced, reportOnly: "limit" as const },
    };
    assert.ok(observedSetting(finding, incomplete, t).includes(t("value.unassessed")));
    assert.equal(
      settingRows("csp", incomplete, t).find((r) => r.key === "value.reportOnly")?.value,
      t("csp.limit"),
    );
  }
  for (const invalid of ["value.anyOrigin", "'nonce-private-canary'"]) {
    assert.equal(
      isReport({
        ...sample,
        settings: { ...settings, csp: { enforced: { policies: [policy(invalid)] } } },
      }),
      false,
    );
  }
});

test("the transport row shows the recorded TLS version and preserves the HTTP upgrade", () => {
  const sample = report();
  assert.ok(isReport(sample));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const settings = {
      hsts: null,
      framing: null,
      nosniff: null,
      facts: [{ labelKey: "fact.https.tls", valueKey: "value.tls12" }],
    };
    for (const key of ["https", "httpsAfterHttp"]) {
      const finding: Finding = { ...sample.findings[0]!, detailKey: `detail.${key}` };
      assert.equal(observedSetting(finding, settings, t), `${t(`observed.${key}`)} · TLS 1.2`);
      assert.equal(observedSetting(finding, null, t), t(`observed.${key}`));
    }
  }
});

test("quick settings cover every recorded detail in both languages and keep exact live HSTS values", () => {
  for (const dictionary of [en, pl]) {
    const messages: Record<string, string> = dictionary;
    for (const key of Object.keys(messages).filter((key) => key.startsWith("detail."))) {
      const summary = messages[key.replace("detail.", "observed.")];
      assert.ok(summary?.trim(), key);
    }
    const t = (key: string) => messages[key] ?? key;
    const r = report();
    const result = {
      ...r,
      settings: {
        hsts: { maxAgeSeconds: "18446744073709551615", includeSubdomains: true },
        nosniff: null,
        framing: null,
      },
    };
    assert.ok(isReport(result));
    const finding = { ...result.findings[1]!, detailKey: "detail.hsts" };
    assert.ok(observedSetting(finding, result.settings, t).includes("18446744073709551615"));
    assert.equal(observedSetting(finding, null, t), "max-age > 0");
    for (const value of ["18446744073709551616", "-1", "secret-canary", 31536000]) {
      assert.equal(
        isReport({
          ...result,
          settings: {
            ...result.settings,
            hsts: { maxAgeSeconds: value, includeSubdomains: false },
          },
        }),
        false,
      );
    }
    assert.equal(
      isReport({ ...result, settings: { ...result.settings, framing: "secret-canary" } }),
      false,
    );
  }
});

test("saved feature settings and origin are available in both languages", () => {
  const settings = {
    hsts: null,
    framing: null,
    nosniff: null,
    corsOrigin: "https://client.test",
    facts: [{ labelKey: "fact.permissions.camera", valueKey: "value.emptyAllowlist" }],
  };
  assert.ok(isReport({ ...report(), settings }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    assert.equal(settingRows("permissions", settings, t)[0]?.value, t("value.emptyAllowlist"));
    assert.equal(settingRows("cors", settings, t)[0]?.value, "https://client.test");
  }
  assert.equal(
    isReport({
      ...report(),
      settings: { ...settings, corsOrigin: "https://client.test/?token=secret" },
    }),
    false,
  );
  assert.equal(
    isReport({
      ...report(),
      settings: { ...settings, facts: [{ labelKey: "private", valueKey: "value.undeclared" }] },
    }),
    false,
  );
});

test("permission rows distinguish declarations and expand long origin lists in both languages", () => {
  const origins = ["https://*.video.example:8443", "http://[::1]", "https://meet.example"];
  const sources = { includesSelf: true, origins, unrecognized: true };
  const permissions = {
    camera: { sources },
    microphone: "empty",
    geolocation: "undeclared",
  } as const;
  const settings = { permissions, hsts: null, framing: null, nosniff: null };
  assert.ok(isReport({ ...report(), settings }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const summary = settingRows("permissions", settings, t, true);
    const full = settingRows("permissions", settings, t);
    assert.equal(
      summary[0]?.value,
      [
        t("permissions.self"),
        t("permissions.originCount").replace("{count}", "3"),
        t("permissions.unrecognized"),
      ].join(", "),
    );
    assert.equal(
      full[0]?.value,
      [t("permissions.self"), ...origins, t("permissions.unrecognized")].join("\n"),
    );
    assert.equal(full[1]?.value, t("value.emptyAllowlist"));
    assert.equal(full[2]?.value, t("value.undeclared"));
    const short = {
      ...settings,
      permissions: {
        ...permissions,
        camera: { sources: { ...sources, origins: origins.slice(0, 2) } },
      },
    };
    assert.ok(
      settingRows("permissions", short, t, true)[0]?.value.includes(origins.slice(0, 2).join(", ")),
    );
  }
  const accepts = (camera: unknown) =>
    isReport({ ...report(), settings: { ...settings, permissions: { ...permissions, camera } } });
  for (const invalid of [
    "https://u:secret@host.test",
    "https://a.test/?token",
    "https://a.test\n",
    "https://*.127.0.0.1",
    "https://*.*.a.test",
    "https://host.test:443",
    "https://.test",
  ]) {
    assert.equal(accepts({ sources: { ...sources, origins: [invalid] } }), false);
  }
  assert.equal(accepts({ sources: { ...sources, origins: [origins[0], origins[0]] } }), false);
  assert.equal(accepts({ sources: { ...sources, origins: [], unrecognized: false } }), false);
  assert.equal(
    accepts({
      sources: {
        ...sources,
        origins: Array.from({ length: 400 }, (_, i) => `https://host${i}.example`),
      },
    }),
    false,
  );
  assert.equal(
    isReport({
      ...report(),
      settings: {
        ...settings,
        facts: [{ labelKey: "fact.permissions.camera", valueKey: "value.undeclared" }],
      },
    }),
    false,
  );
});

test("permission policy columns keep reporting separate from enforcement and retain partial results", () => {
  const sample = report();
  const base = { hsts: null, framing: null, nosniff: null };
  const declared = {
    parsed: { camera: "empty", microphone: "anyOrigin", geolocation: "undeclared" },
  } as const;
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const modes: PermissionPolicies = { enforced: "missing", reportOnly: declared };
    assert.ok(isReport({ ...sample, settings: { ...base, permissionPolicies: modes } }));
    const rows = permissionPolicyTable(modes, t, true);
    assert.equal(rows[1]?.enforced, t("permissions.headerMissing"));
    assert.equal(rows[1]?.reportOnly, t("permissions.empty"));
    assert.equal(rows[2]?.reportOnly, t("value.anyOrigin"));
    assert.equal(rows[3]?.reportOnly, t("value.undeclared"));
    for (const state of ["invalid", "limited"] as const) {
      const result = permissionPolicyTable({ enforced: declared, reportOnly: state }, t, false);
      assert.equal(result[1]?.enforced, t("permissions.empty"));
      assert.equal(
        result[1]?.reportOnly,
        t(state === "invalid" ? "permissions.headerInvalid" : "permissions.headerLimited"),
      );
    }
    const absent = permissionPolicyTable({ enforced: "missing", reportOnly: "missing" }, t, true);
    assert.equal(absent.length, 1);
    const keys = permissionPolicyTable({ enforced: declared, reportOnly: declared }, t, false).map(
      (r) => r.key,
    );
    assert.equal(new Set(keys).size, 4);
  }
  for (const invalid of [
    { enforced: "missing" },
    { enforced: "missing", reportOnly: null },
    { enforced: "missing", reportOnly: "private-canary" },
    {
      enforced: declared,
      reportOnly: {
        parsed: {
          ...declared.parsed,
          camera: {
            sources: {
              includesSelf: true,
              unrecognized: false,
              origins: ["https://user:secret@host.test"],
            },
          },
        },
      },
    },
  ])
    assert.equal(
      isReport({ ...sample, settings: { ...base, permissionPolicies: invalid } }),
      false,
    );
  for (const legacy of [
    { permissions: declared.parsed },
    { facts: [{ labelKey: "fact.permissions.camera", valueKey: "value.anyOrigin" }] },
  ])
    assert.equal(
      isReport({
        ...sample,
        settings: {
          ...base,
          ...legacy,
          permissionPolicies: { enforced: declared, reportOnly: "missing" },
        },
      }),
      false,
    );
});

test("additional permission features preserve coverage and align different policy columns", () => {
  const base = { camera: "undeclared", microphone: "empty", geolocation: "selfOnly" } as const;
  const sample = report();
  const accepts = (additional: unknown) =>
    isReport({
      ...sample,
      settings: {
        hsts: null,
        framing: null,
        nosniff: null,
        permissionPolicies: {
          enforced: { parsed: { ...base, additional } },
          reportOnly: "missing",
        },
      },
    });
  assert.equal(permissionFeatures.length, 20);
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const additional = Object.fromEntries(
      permissionFeatures.map((f) => [f.name, "undeclared" as const]),
    );
    for (const feature of permissionFeatures) {
      assert.notEqual(t(feature.labelKey), feature.labelKey);
      assert.ok(accepts({ [feature.name]: "empty" }));
    }
    const policies: PermissionPolicies = {
      enforced: { parsed: { ...base, additional: { ...additional, usb: "anyOrigin" } } },
      reportOnly: {
        parsed: { ...base, additional: { "display-capture": "empty", usb: "selfOnly" } },
      },
    };
    const full = permissionPolicyTable(policies, t, false);
    const brief = permissionPolicyTable(policies, t, true);
    assert.equal(full.length, 24);
    assert.equal(brief.length, 6);
    assert.equal(full.find((r) => r.key === "permissions.usb")?.enforced, t("value.anyOrigin"));
    assert.equal(full.find((r) => r.key === "permissions.usb")?.reportOnly, t("value.selfOnly"));
    assert.equal(
      full.find((r) => r.key === "permissions.bluetooth")?.reportOnly,
      t("permissions.notRecorded"),
    );
    assert.equal(
      brief.find((r) => r.key === "permissions.displayCapture")?.reportOnly,
      t("permissions.empty"),
    );
    assert.equal(
      hiddenPermissionFeatures(policies, t),
      t("permissions.hiddenFeatures").replace("{count}", "18"),
    );
    const old: PermissionPolicies = { enforced: { parsed: base }, reportOnly: "missing" };
    assert.equal(permissionPolicyTable(old, t, false).length, 4);
    assert.equal(hiddenPermissionFeatures(old, t), "");
  }
  for (const additional of [
    null,
    [],
    { USB: "empty" },
    { camera: "empty" },
    { privateCanary: "empty" },
    { usb: "invalid" },
    {
      usb: {
        sources: { includesSelf: false, unrecognized: false, origins: ["https://x.test/?secret"] },
      },
    },
  ]) {
    assert.equal(accepts(additional), false);
  }
  const sources = {
    sources: {
      includesSelf: false,
      unrecognized: false,
      origins: Array.from({ length: 100 }, (_, i) => `https://long-host-${i}.example`),
    },
  };
  assert.ok(accepts({ usb: sources }));
  assert.equal(accepts({ usb: sources, hid: sources }), false);
});

test("the protocol of an observed response stays independent of a separate HTTP/3 result", () => {
  const input = report();
  assert.ok(isReport({ ...input, httpVersion: "HTTP/2", http3Probe: "confirmed" }));
  assert.ok(isReport({ ...input, httpVersion: "HTTP/1.1", http3Probe: "timedOut" }));
  assert.ok(isReport(input));
  assert.equal(isReport({ ...input, httpVersion: "<arbitrary value>" }), false);
  assert.equal(isReport({ ...input, http3Probe: "unsupported" }), false);
  assert.ok(isReport(input));
  const check = { ...input.findings[3]!, detailKey: "detail.nosniffMissing" };
  assert.equal(settingState(check, null), "state.unknown");
  assert.equal(
    settingState(check, { nosniff: "observed.absent", framing: null, hsts: null }),
    "state.absent",
  );
  assert.equal(
    settingState(check, { nosniff: "observed.repeated", framing: null, hsts: null }),
    "state.invalid",
  );
});

test("comparison accepts matched check IDs and rejects invalid response contexts and pairs", () => {
  const first = report();
  const pair = { first: first.findings[0], second: first.findings[0], newWarning: false };
  const result = {
    first,
    second: first,
    changes: [pair],
    contextDiffers: false,
    compared: checkIds.length,
    newWarnings: 0,
    repeatedWarnings: 0,
  };
  assert.ok(isReportComparison(result));
  assert.ok(isReportComparison({ ...result, changes: [] }));
  assert.equal(isReportComparison({ ...result, changes: [pair, pair] }), false);
  const warned = { ...pair, second: { ...pair.second!, status: "warning" }, newWarning: true };
  assert.ok(isReportComparison({ ...result, changes: [warned], newWarnings: 1 }));
  assert.ok(isReportComparison({ ...result, repeatedWarnings: checkIds.length }));
  for (const broken of [
    { changes: [warned] },
    { changes: [{ ...pair, newWarning: true }], newWarnings: 1 },
    { changes: [{ first: pair.first, second: pair.second }] },
    { compared: 8 },
    { repeatedWarnings: -1 },
    { repeatedWarnings: 0.5 },
    { changes: [warned], newWarnings: 1, repeatedWarnings: checkIds.length },
  ])
    assert.equal(isReportComparison({ ...result, ...broken }), false, JSON.stringify(broken));
  assert.equal(
    isReportComparison({ ...result, changes: [{ ...pair, second: first.findings[1] }] }),
    false,
  );
  assert.equal(
    isReportComparison({ ...result, second: { ...first, origin: "https://example.test/private" } }),
    false,
  );
  assert.equal(
    isReportComparison({
      ...result,
      changes: [{ ...pair, first: { ...pair.first, detailKey: "private-canary" } }],
    }),
    false,
  );
});

function report() {
  return {
    schemaVersion: 3,
    authentication: "none",
    origin: "https://example.test",
    httpStatus: 200,
    redirectsFollowed: 0,
    redirectStopped: false,
    headerCount: 1,
    elapsedMs: 12,
    findings: checkIds.map((id) => ({
      id,
      status: "review",
      titleKey: `check.${id}`,
      detailKey: "detail.redirectStopped",
      guidanceKey: "guidance.redirect",
    })),
  };
}

test("the desktop accepts version 3 guidance and ignores additional fields", () => {
  const value = report();
  assert.equal(isReport(value), true);
  assert.equal(isReport({ ...value, futureMetadata: true }), true);
  value.findings.forEach((f) => Object.assign(f, { futureField: true }));
  assert.equal(isReport(value), true);
});

test("the status counts include every finding and keep empty categories visible", () => {
  const input = report();
  for (const [index, status] of ["pass", "warning", "warning", "notApplicable", "pass"].entries()) {
    input.findings[index]!.status = status;
  }
  assert.ok(isReport(input));
  assert.deepEqual(countFindingsByStatus(input.findings), {
    pass: 2,
    warning: 2,
    review: 4,
    info: 0,
    notApplicable: 1,
  });
});

test("missing or unsupported guidance cannot silently become a desktop result", () => {
  for (const key of [undefined, null, 0, "", "guidance.unknown", "error.response", "__proto__"]) {
    const value = report();
    const first = value.findings[0]!;
    Object.assign(first, { guidanceKey: key });
    assert.equal(isReport(value), false, `unexpected guidance: ${String(key)}`);
  }
});

test("the desktop does not reinterpret old or future report schemas", () => {
  for (const schemaVersion of [1, 2, 4, "3", null]) {
    assert.equal(isReport({ ...report(), schemaVersion }), false);
  }
});

test("the desktop accepts detailed CORS findings and keeps legacy reports readable", () => {
  for (const [detailKey, guidanceKey] of [
    ["detail.corsPresent", "guidance.cors"],
    ["detail.corsExplicitCredentials", "guidance.cors"],
    ["detail.corsUncertain", "guidance.corsInspect"],
    ["detail.corsNullCredentials", "guidance.corsNull"],
    ["detail.corsCredentialsInvalid", "guidance.corsCredentials"],
    ["detail.corsWildcardCredentials", "guidance.corsWildcardCredentials"],
  ] as const) {
    const value = report();
    Object.assign(value.findings[7]!, { detailKey, guidanceKey });
    assert.equal(isReport(value), true, detailKey);
  }
});

test("the desktop accepts detailed CSP findings and preserves legacy report keys", () => {
  for (const [detailKey, guidanceKey] of [
    ["detail.cspPresent", "guidance.csp"],
    ["detail.cspScriptSources", "guidance.csp"],
    ["detail.cspScriptPartial", "guidance.csp"],
    ["detail.cspNoScriptPolicy", "guidance.csp"],
    ["detail.cspEmpty", "guidance.csp"],
    ["detail.cspInline", "guidance.cspScriptKeywords"],
    ["detail.cspEval", "guidance.cspScriptKeywords"],
    ["detail.cspInlineEval", "guidance.cspScriptKeywords"],
    ["detail.cspMultiple", "guidance.cspMultiple"],
    ["detail.cspUncertain", "guidance.cspInspect"],
    ["detail.cspLimited", "guidance.cspInspect"],
  ] as const) {
    const value = report();
    Object.assign(value.findings[2]!, { detailKey, guidanceKey });
    assert.equal(isReport(value), true, detailKey);
  }
});

test("imported reports cannot carry duplicate findings, arbitrary text or unsafe numbers", () => {
  const duplicate = report();
  duplicate.findings[1] = duplicate.findings[0]!;
  assert.equal(isReport(duplicate), false);
  for (const [key, value] of [
    ["httpStatus", 200.5],
    ["headerCount", 1.5],
    ["redirectsFollowed", 0.5],
    ["elapsedMs", Number.MAX_SAFE_INTEGER + 1],
    ["elapsedMs", Infinity],
    ["origin", "https://example.test/private"],
    ["origin", "https://user:secret@example.test"],
    ["origin", "https://example.test/"],
    ["origin", "https://example.test\n"],
  ] as const) {
    assert.equal(isReport({ ...report(), [key]: value }), false, key);
  }
  for (const [key, value] of [
    ["id", "unknown"],
    ["titleKey", "check.cors"],
    ["detailKey", "__proto__"],
    ["detailKey", "error.response"],
    ["titleKey", "constructor"],
  ] as const) {
    const input = report();
    Object.assign(input.findings[0]!, { [key]: value });
    assert.equal(isReport(input), false, key);
  }
  assert.equal(isReport({ ...report(), authentication: "bearer", redirectsFollowed: 1 }), false);
  assert.equal(
    isReport({ ...report(), authentication: "bearer", origin: "http://example.test" }),
    false,
  );
});
