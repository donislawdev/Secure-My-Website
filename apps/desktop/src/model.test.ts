import assert from "node:assert/strict";
import { test } from "node:test";
import { checkIds } from "./checks.ts";
import { type Finding, isReport, isReportComparison } from "./model.ts";
import { observedSetting, settingRows, settingState } from "./observedSettings.ts";
import { permissionPolicyTable, type PermissionPolicies } from "./permissionSettings.ts";
import permissionFeatures from "../../../resources/permission-features.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import cspHostCases from "../../../crates/header-audit/tests/fixtures/csp-host-sources.json" with { type: "json" };
import catalogFixture from "./catalog/fixture-report.json" with { type: "json" };
import "./checks.test.ts";
import "./project.test.ts";
import "./accepted.test.ts";
import "./cspSelection.test.ts";
import "./corsMaxAge.test.ts";
import "./corsProbe.test.ts";
import "./exposedFiles.test.ts";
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
import "./social/content.test.ts";
import "./site/facts.test.ts";
import "./cookies.test.ts";
import "./disclosure.test.ts";
import "./cache.test.ts";
import "./legacy.test.ts";
import "./isolation.test.ts";
import "./language.test.ts";
import "./scan.test.ts";
import "./progress.test.ts";
import "./domainChecks.test.ts";
import "./pages.test.ts";
import "./audit/summary.test.ts";
import "./audit/requestNote.test.ts";
import "./audit/differences.test.ts";

const noSettings = { hsts: null, nosniff: null, framing: null, facts: [] };
/** A parsed permission policy lists every catalog feature. */
const undeclaredFeatures = Object.fromEntries(
  permissionFeatures.map((f) => [f.name, "undeclared" as const]),
);

test("Content-Type appears beside nosniff and survives report validation in both languages", () => {
  const finding: Finding = {
    id: "nosniff",
    status: "pass",
    titleKey: "check.nosniff",
    detailKey: "detail.nosniff",
    guidanceKey: "guidance.nosniff",
  };
  const settings = { hsts: null, framing: null, nosniff: null, facts: [] };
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
      const unobserved = contentType === null ? { ...settings, contentType } : settings;
      assert.deepEqual(settingRows("nosniff", unobserved, t), []);
    }
  }
});

test("CSP host details validate saved projections and preserve policy scope in both languages", () => {
  const policy = (sources: unknown) => ({
    directives: { "img-src": ["value.cspHosts"] },
    otherDirectives: false,
    hostSources: { "img-src": sources },
    duplicateDirectives: {},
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
    {
      directives: { "img-src": ["value.cspHosts"] },
      otherDirectives: false,
      hostSources: {},
      duplicateDirectives: {},
    },
    {
      directives: { "img-src": ["value.cspSelf"] },
      hostSources: { "img-src": [host("host.test")] },
      otherDirectives: false,
      duplicateDirectives: {},
    },
    {
      directives: { "img-src": ["value.cspSelf"] },
      hostSources: null,
      otherDirectives: false,
      duplicateDirectives: {},
    },
    {
      directives: { "img-src": ["value.cspHosts"] },
      hostSources: { "report-uri": [host("host.test")] },
      otherDirectives: false,
      duplicateDirectives: {},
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
            duplicateDirectives: {},
          },
        ],
      },
      reportOnly: {
        policies: [
          {
            directives: { "img-src": ["value.cspHosts"] },
            otherDirectives: false,
            hostSources: { "img-src": [host("cdn.test")] },
            duplicateDirectives: {},
          },
        ],
      },
    },
    facts: [],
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
    hostSources: {},
    duplicateDirectives: {},
  });
  const settings = {
    hsts: null,
    framing: null,
    nosniff: null,
    csp: {
      enforced: { policies: [policy("value.cspSelf"), policy("value.cspNone")] },
      reportOnly: { policies: [policy("value.cspNonce")] },
    },
    facts: [],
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

const emptyCspLoad = {
  found: 0,
  blocked: 0,
  inlineBlocked: 0,
  reportOnly: 0,
  uncertain: 0,
  more: false,
  blockedExamples: [],
  reportOnlyExamples: [],
  scriptOrigins: [],
  scriptOriginCount: 0,
  styleOrigins: [],
  styleOriginCount: 0,
};

test("the CSP rows say how much of the page was read and only shapes the engine writes open", () => {
  const sample = report();
  const withPage = (page: unknown) => ({ ...sample.settings, page });
  const rowsOf = (page: unknown, t: (key: string) => string) =>
    new Map(settingRows("csp", withPage(page) as never, t).map((row) => [row.key, row.value]));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = rowsOf({ bytes: 512, end: "limit", metaPolicies: 2 }, t);
    assert.ok(rows.get("page.read")?.includes("512"));
    assert.ok(rows.get("page.metaCsp")?.startsWith("2"));
    const unreadable = rowsOf({ bytes: 0, end: "unreadable", metaPolicies: 0 }, t);
    assert.equal(unreadable.get("page.read"), t("page.unreadable"));
    assert.equal(unreadable.has("page.metaCsp"), false);
  }
  // A page that was read always records its external code and how the CSP
  // treats its scripts, even when there are none.
  const external = {
    total: 0,
    unchecked: 0,
    blocked: 0,
    uncheckedExamples: [],
    blockedExamples: [],
  };
  const read = { external, cspLoad: emptyCspLoad };
  for (const page of [
    { bytes: 2 * 1024 * 1024 + 1, end: "complete", metaPolicies: 0, ...read },
    { bytes: 1, end: "unreadable", metaPolicies: 0 },
    { bytes: 1, end: "partial", metaPolicies: 0, ...read },
    { bytes: 1, end: "complete", metaPolicies: 256, ...read },
    { bytes: 1, end: "complete", metaPolicies: 1 },
    { bytes: 1, end: "complete", metaPolicies: 1, external },
    { bytes: 1, end: "complete", metaPolicies: 1, ...read, referrerMeta: "never" },
    { bytes: 1, end: "unreadable", metaPolicies: 0, referrerMeta: "origin" },
  ]) {
    assert.equal(isReport({ ...sample, settings: withPage(page) }), false, JSON.stringify(page));
  }
  assert.ok(
    isReport({
      ...sample,
      settings: withPage({ bytes: 1, end: "complete", metaPolicies: 1, ...read }),
    }),
  );
  const referrer = withPage({
    bytes: 1,
    end: "complete",
    metaPolicies: 0,
    ...read,
    referrerMeta: "no-referrer",
  });
  assert.ok(isReport({ ...sample, settings: referrer }));
  const t = (key: string) => (en as Record<string, string>)[key] ?? key;
  const rows = settingRows("referrer", referrer as never, t);
  assert.ok(rows.some((row) => row.key === "page.referrerMeta" && row.value === "no-referrer"));
});

test("mixed content and integrity rows list counts and addresses, and only saved shapes open", () => {
  const sample = report();
  const insecure = {
    forms: 1,
    formsOtherHost: 0,
    active: 2,
    passive: 0,
    examples: [{ kind: "script", address: "http://cdn.test/a.js" }],
  };
  const external = {
    total: 3,
    unchecked: 1,
    blocked: 1,
    uncheckedExamples: [{ kind: "style", address: "https://fonts.test/a.css" }],
    blockedExamples: [{ kind: "script", address: "https://cdn.test/b.js" }],
  };
  const page = {
    bytes: 900,
    end: "complete",
    metaPolicies: 0,
    insecure,
    external,
    cspLoad: emptyCspLoad,
  };
  const settings = { ...sample.settings, page };
  assert.ok(isReport({ ...sample, settings }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = (id: string) =>
      new Map(settingRows(id, settings as never, t).map((row) => [row.key, row.value]));
    const mixed = rows("mixed");
    assert.ok(mixed.get("page.read")?.includes("900"));
    assert.equal(mixed.get("mixed.examples"), `http://cdn.test/a.js (${t("resource.script")})`);
    const integrity = rows("integrity");
    assert.ok(integrity.get("integrity.unchecked")?.startsWith("https://fonts.test/a.css"));
    assert.ok(integrity.get("integrity.blocked")?.startsWith("https://cdn.test/b.js"));
  }
  const broken = [
    { ...page, insecure: { ...insecure, formsOtherHost: 2 } },
    {
      ...page,
      insecure: { ...insecure, examples: [{ kind: "script", address: "https://a.test/" }] },
    },
    { ...page, insecure: { ...insecure, examples: [{ kind: "x", address: "http://a.test/" }] } },
    {
      ...page,
      insecure: { ...insecure, examples: [{ kind: "image", address: "http://a.test/?q" }] },
    },
    { ...page, external: { ...external, unchecked: 3 } },
    {
      ...page,
      external: { ...external, uncheckedExamples: [{ kind: "image", address: "https://a.test/" }] },
    },
    { ...page, external: undefined },
    { bytes: 0, end: "unreadable", metaPolicies: 0, external },
  ];
  for (const value of broken) {
    assert.equal(isReport({ ...sample, settings: { ...sample.settings, page: value } }), false);
  }
});

test("CSP load rows count, list and name origins, and only saved shapes open", () => {
  const sample = report();
  const cspLoad = {
    found: 30,
    blocked: 2,
    inlineBlocked: 1,
    reportOnly: 1,
    uncertain: 0,
    more: false,
    blockedExamples: [{ kind: "script", address: "https://widget.test/w.js" }],
    reportOnlyExamples: [{ kind: "style", address: "https://fonts.test/f.css" }],
    scriptOrigins: ["https://shop.test", "https://widget.test"],
    scriptOriginCount: 22,
    styleOrigins: ["https://fonts.test"],
    styleOriginCount: 1,
  };
  const external = {
    total: 0,
    unchecked: 0,
    blocked: 0,
    uncheckedExamples: [],
    blockedExamples: [],
  };
  const page = { bytes: 900, end: "complete", metaPolicies: 0, external, cspLoad };
  const settings = { ...sample.settings, page };
  assert.ok(isReport({ ...sample, settings }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = new Map(
      settingRows("cspload", settings as never, t).map((row) => [row.key, row.value]),
    );
    assert.ok(rows.get("page.read")?.includes("900"));
    assert.ok(rows.get("cspLoad.found")?.includes("30"));
    assert.ok(rows.get("cspLoad.blocked")?.startsWith("https://widget.test/w.js"));
    assert.ok(rows.get("cspLoad.reportOnly")?.startsWith("https://fonts.test/f.css"));
    assert.ok(rows.get("cspLoad.scriptOrigins")?.includes("20"));
    assert.equal(rows.get("cspLoad.styleOrigins"), "https://fonts.test");
  }
  for (const broken of [
    { ...cspLoad, inlineBlocked: 3 },
    { ...cspLoad, blocked: 20, reportOnly: 20 },
    { ...cspLoad, more: "no" },
    { ...cspLoad, scriptOrigins: ["https://shop.test/path"] },
    { ...cspLoad, styleOriginCount: 0 },
    { ...cspLoad, blockedExamples: [{ kind: "image", address: "https://a.test/" }] },
    undefined,
  ]) {
    const value = { ...page, cspLoad: broken };
    assert.equal(isReport({ ...sample, settings: { ...sample.settings, page: value } }), false);
  }
});

test("reporting and security.txt rows read the saved checks, and only saved shapes open", () => {
  const sample = report();
  const reporting = {
    endpoints: ["csp"],
    insecureEndpoints: ["old"],
    endpointsUnreadable: false,
    legacyGroups: ["g"],
    targets: [
      { source: "csp", name: "csp" },
      { source: "coop", name: "old" },
      { source: "nel", name: "csp" },
    ],
    otherTargets: 0,
    reportUri: 2,
    reportUriInsecure: 1,
    truncated: false,
  };
  const securityTxt = {
    address: "https://shop.test/.well-known/security.txt",
    status: 200,
    end: {
      kind: "found",
      file: {
        bytes: 120,
        contacts: ["mailto:security@shop.test"],
        contactCount: 3,
        contactsInsecure: 0,
        expires: "2027-12-31T23:00:00Z",
        expiresCount: 1,
        canonicalCount: 1,
        canonicalMatches: true,
        signed: true,
      },
    },
  };
  const integrityPolicy = {
    enforced: {
      destinations: ["script"],
      unreadable: false,
      blocked: 2,
      blockedExamples: [{ kind: "script", address: "https://shop.test/own.js" }],
    },
    reportOnly: { destinations: [], unreadable: true, blockedExamples: [] },
  };
  const settings = { ...sample.settings, reporting, securityTxt, integrityPolicy };
  assert.ok(isReport({ ...sample, settings }));
  const policyRows = new Map(
    settingRows(
      "integrity",
      settings as never,
      (key) => (en as Record<string, string>)[key] ?? key,
    ).map((row) => [row.key, row.value]),
  );
  assert.ok(policyRows.get("integrityPolicy.enforced")?.includes("2"));
  assert.equal(policyRows.get("integrityPolicy.blockedExamples"), "https://shop.test/own.js");
  assert.equal(policyRows.get("integrityPolicy.reportOnly"), en["integrityPolicy.unreadable"]);
  for (const broken of [
    { enforced: { ...integrityPolicy.enforced, destinations: ["script", "script"] } },
    { enforced: { ...integrityPolicy.enforced, blocked: 0 } },
    { reportOnly: { destinations: ["style"], unreadable: true, blockedExamples: [] } },
    {},
  ]) {
    const value = { ...sample.settings, integrityPolicy: broken };
    assert.equal(isReport({ ...sample, settings: value }), false, JSON.stringify(broken));
  }
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = (id: string) =>
      new Map(settingRows(id, settings as never, t).map((row) => [row.key, row.value]));
    const targets = rows("reporting").get("reporting.targets") ?? "";
    assert.ok(targets.includes(t("reporting.stateEndpoint")));
    assert.ok(targets.includes(t("reporting.stateInsecure")));
    // NEL reads only the old Report-To groups, so "csp" has no address for it.
    assert.ok(targets.includes(t("reporting.stateMissing")));
    const file = rows("securitytxt");
    assert.ok(file.get("securityTxt.address")?.includes("200"));
    assert.ok(file.get("securityTxt.contacts")?.includes("2"));
    assert.equal(file.get("securityTxt.expires"), "2027-12-31T23:00:00Z");
    assert.equal(file.get("securityTxt.signed"), t("securityTxt.signedValue"));
  }
  const brokenFile = (change: Record<string, unknown>) => ({
    ...securityTxt,
    end: { kind: "found", file: { ...securityTxt.end.file, ...change } },
  });
  for (const broken of [
    { reporting: { ...reporting, endpoints: ["two words"] } },
    { reporting: { ...reporting, reportUriInsecure: 3 } },
    { reporting: { ...reporting, targets: [{ source: "hpkp", name: "a" }] } },
    { securityTxt: { ...securityTxt, address: "http://shop.test/.well-known/security.txt" } },
    { securityTxt: brokenFile({ contactsInsecure: 4 }) },
    { securityTxt: brokenFile({ expires: "next year" }) },
    { securityTxt: brokenFile({ canonicalCount: 0 }) },
    { securityTxt: { ...securityTxt, end: { kind: "failed", key: "anything" } } },
  ]) {
    const value = { ...sample.settings, ...broken };
    assert.equal(isReport({ ...sample, settings: value }), false, JSON.stringify(broken));
  }
});

test("CAA records are checked and say who may issue each kind of certificate", () => {
  const issuers = (names: string[]) => ({
    names,
    count: names.length,
    unreadable: 0,
    conditions: false,
  });
  const records = {
    domain: "shop.test",
    issue: { ...issuers(["ca.test"]), count: 4, unreadable: 2, conditions: true },
    issueWildcard: issuers([]),
    unknownCritical: true,
  };
  const found = (change: Record<string, unknown>) => ({
    host: "www.shop.test",
    end: { kind: "found", records: { ...records, ...change } },
  });
  const sample = report();
  const withCaa = (caa: unknown) => ({ ...sample, settings: { ...sample.settings, caa } });
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const rows = (caa: unknown) => {
      const report: unknown = withCaa(caa);
      assert.ok(isReport(report), JSON.stringify(caa));
      return settingRows("caa", report.settings, t).map((row) => [row.key, row.value]);
    };
    assert.deepEqual(rows(found({})), [
      ["caa.domain", "shop.test"],
      ["caa.issue", `ca.test ${t("value.andMore").replace("{count}", "3")}`],
      ["caa.wildcard", t("caa.nobody")],
      ["caa.conditions", t("caa.conditionsValue")],
      ["caa.unreadable", "2"],
      ["caa.critical", t("caa.criticalValue")],
    ]);
    // Without a record for wildcard certificates, the one for ordinary ones decides.
    const plain = { issue: issuers(["ca.test"]), issueWildcard: null, unknownCritical: false };
    assert.deepEqual(rows(found(plain)).slice(1), [
      ["caa.issue", "ca.test"],
      ["caa.wildcard", "ca.test"],
    ]);
    const open = rows(found({ ...plain, issue: null }));
    assert.deepEqual(open[1], ["caa.issue", t("caa.anyone")]);
    const missing = { host: "www.shop.test", end: { kind: "missing" } };
    assert.deepEqual(rows(missing), [["caa.asked", "www.shop.test, shop.test, test"]]);
    assert.deepEqual(rows({ host: "[::1]", end: { kind: "notPublic" } }), []);
  }
  for (const broken of [
    { host: "", end: { kind: "missing" } },
    { host: "shop.test", end: { kind: "failed" } },
    { host: "shop.test", end: { kind: "missing", records } },
    found({ domain: "other.test" }),
    found({ issue: { ...issuers(["ca.test"]), count: 0 } }),
    found({ issue: issuers(["two words"]) }),
    found({ issue: issuers(Array.from({ length: 11 }, (_, at) => `ca${at}.test`)) }),
    found({ account: "1" }),
  ]) {
    assert.equal(isReport(withCaa(broken)), false, JSON.stringify(broken));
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
    for (const key of [
      "https",
      "httpsAfterHttp",
      "certificateRenewalDue",
      "certificateEndsSoon",
      "certificateChain",
      "httpsOldTls",
    ]) {
      const finding: Finding = { ...sample.findings[0]!, detailKey: `detail.${key}` };
      assert.equal(observedSetting(finding, settings, t), `${t(`observed.${key}`)} · TLS 1.2`);
      assert.equal(observedSetting(finding, noSettings, t), t(`observed.${key}`));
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
        facts: [],
      },
    };
    assert.ok(isReport(result));
    const finding = { ...result.findings[1]!, detailKey: "detail.hsts" };
    assert.ok(observedSetting(finding, result.settings, t).includes("18446744073709551615"));
    assert.equal(observedSetting(finding, noSettings, t), "max-age > 0");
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

test("the saved CORS origin is available in both languages", () => {
  const settings = { ...noSettings, corsOrigin: "https://client.test" };
  assert.ok(isReport({ ...report(), settings }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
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
  const parsed = {
    camera: { sources },
    microphone: "empty",
    geolocation: "undeclared",
    additional: undeclaredFeatures,
  } as const;
  const policies = (camera: unknown): unknown => ({
    enforced: { parsed: { ...parsed, camera } },
    reportOnly: "missing",
  });
  const accepts = (camera: unknown) =>
    isReport({ ...report(), settings: { ...noSettings, permissionPolicies: policies(camera) } });
  assert.ok(accepts({ sources }));
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const table = (camera: unknown, compact: boolean) =>
      permissionPolicyTable(policies(camera) as PermissionPolicies, t, compact);
    const summary = table({ sources }, true);
    const full = table({ sources }, false);
    assert.equal(
      summary[1]?.enforced,
      [
        t("permissions.self"),
        t("permissions.originCount").replace("{count}", "3"),
        t("permissions.unrecognized"),
      ].join(", "),
    );
    assert.equal(
      full[1]?.enforced,
      [t("permissions.self"), ...origins, t("permissions.unrecognized")].join("\n"),
    );
    assert.equal(full[2]?.enforced, t("permissions.empty"));
    assert.equal(full[3]?.enforced, t("value.undeclared"));
    const short = { sources: { ...sources, origins: origins.slice(0, 2) } };
    assert.ok(table(short, true)[1]?.enforced.includes(origins.slice(0, 2).join(", ")));
  }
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
  // Permissions have a structured field and are never stored as facts.
  assert.equal(
    isReport({
      ...report(),
      settings: {
        ...noSettings,
        facts: [{ labelKey: "fact.permissions.camera", valueKey: "value.undeclared" }],
      },
    }),
    false,
  );
});

test("permission policy columns keep reporting separate from enforcement and retain partial results", () => {
  const sample = report();
  const base = { hsts: null, framing: null, nosniff: null, facts: [] };
  const declared = {
    parsed: {
      camera: "empty",
      microphone: "anyOrigin",
      geolocation: "undeclared",
      additional: undeclaredFeatures,
    },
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
    assert.equal(new Set(keys).size, 4 + permissionFeatures.length);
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
  assert.equal(
    isReport({
      ...sample,
      settings: {
        ...base,
        facts: [{ labelKey: "fact.permissions.camera", valueKey: "value.anyOrigin" }],
        permissionPolicies: { enforced: declared, reportOnly: "missing" },
      },
    }),
    false,
  );
});

test("additional permission features cover the catalog and align different policy columns", () => {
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
        facts: [],
      },
    });
  const withCatalog = (changes: Record<string, unknown>) => ({ ...undeclaredFeatures, ...changes });
  assert.equal(permissionFeatures.length, 20);
  for (const dictionary of [en, pl]) {
    const t = (key: string) => (dictionary as Record<string, string>)[key] ?? key;
    const additional = undeclaredFeatures;
    for (const feature of permissionFeatures) {
      assert.notEqual(t(feature.labelKey), feature.labelKey);
      assert.ok(accepts(withCatalog({ [feature.name]: "empty" })));
    }
    const policies: PermissionPolicies = {
      enforced: { parsed: { ...base, additional: { ...additional, usb: "anyOrigin" } } },
      reportOnly: {
        parsed: {
          ...base,
          additional: { ...additional, "display-capture": "empty", usb: "selfOnly" },
        },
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
      t("value.undeclared"),
    );
    assert.equal(
      brief.find((r) => r.key === "permissions.displayCapture")?.reportOnly,
      t("permissions.empty"),
    );
  }
  const { usb: _usb, ...incomplete } = undeclaredFeatures;
  for (const additional of [
    null,
    [],
    {},
    incomplete,
    withCatalog({ USB: "empty" }),
    withCatalog({ camera: "empty" }),
    withCatalog({ privateCanary: "empty" }),
    withCatalog({ usb: "invalid" }),
    withCatalog({
      usb: {
        sources: { includesSelf: false, unrecognized: false, origins: ["https://x.test/?secret"] },
      },
    }),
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
  assert.ok(accepts(withCatalog({ usb: sources })));
  assert.equal(accepts(withCatalog({ usb: sources, hid: sources })), false);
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
  assert.equal(settingState(check, noSettings), "state.unknown");
  assert.equal(
    settingState(check, { nosniff: "observed.absent", framing: null, hsts: null, facts: [] }),
    "state.absent",
  );
  assert.equal(
    settingState(check, { nosniff: "observed.repeated", framing: null, hsts: null, facts: [] }),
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
    settings: noSettings,
    http3Probe: "notTested",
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

test("the target of a redirect is shown only by a result that stopped there", () => {
  const to = "https://www.example.test/start";
  const withTarget = (redirectTo: unknown, redirectStopped: boolean) => {
    const value = { ...report(), redirectStopped };
    return isReport({ ...value, settings: { ...value.settings, redirectTo } });
  };
  assert.equal(withTarget(to, true), true);
  assert.equal(withTarget(null, true), true);
  assert.equal(withTarget(null, false), true);
  assert.equal(withTarget(to, false), false);
  for (const hidden of [`${to}?token=1`, "javascript:alert(1)", "/start", 1]) {
    assert.equal(withTarget(hidden, true), false, String(hidden));
  }
});

test("missing or unsupported guidance cannot silently become a desktop result", () => {
  for (const key of [undefined, null, 0, "", "guidance.unknown", "error.response", "__proto__"]) {
    const value = report();
    const first = value.findings[0]!;
    Object.assign(first, { guidanceKey: key });
    assert.equal(isReport(value), false, `unexpected guidance: ${String(key)}`);
  }
});

test("the desktop accepts detailed CORS findings", () => {
  for (const [detailKey, guidanceKey] of [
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

test("the desktop accepts detailed CSP findings", () => {
  for (const [detailKey, guidanceKey] of [
    ["detail.cspScriptSources", "guidance.csp"],
    ["detail.cspBroadSources", "guidance.cspBroadSources"],
    ["detail.cspScriptPartial", "guidance.csp"],
    ["detail.cspNoScriptPolicy", "guidance.csp"],
    ["detail.cspEmpty", "guidance.csp"],
    ["detail.cspInline", "guidance.cspScriptKeywords"],
    ["detail.cspEval", "guidance.cspScriptKeywords"],
    ["detail.cspInlineEval", "guidance.cspScriptKeywords"],
    ["detail.cspNonceRepeated", "guidance.cspNonceRepeated"],
    ["detail.cspBaseUri", "guidance.cspBaseUri"],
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

test("the component catalogue's sample is a report the window reads", () => {
  // The catalogue refuses to open on a sample the model rejects, so a change to a
  // format, such as a longer list of exposed files, must change the sample too.
  assert.ok(isReport(catalogFixture));
  // Canary: the same sample with one answer of exposed files dropped is refused.
  const { exposedFiles, ...settings } = catalogFixture.settings;
  const cut = {
    ...catalogFixture,
    settings: {
      ...settings,
      exposedFiles: { ...exposedFiles, answers: exposedFiles.answers.slice(1) },
    },
  };
  assert.ok(!isReport(cut));
});
