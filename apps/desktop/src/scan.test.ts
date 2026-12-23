import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import cases from "../../../crates/header-audit/tests/fixtures/scan-shapes.json" with { type: "json" };
import { checkIds } from "./checks.ts";
import { type Finding, type FindingStatus, type ReportComparison } from "./model.ts";
import { presentGroups } from "./audit/status.ts";
import {
  finalOrigin,
  isScanComparison,
  isScanRun,
  maxScanAddresses,
  scanFailures,
  type ScanComparison,
  type ScanRun,
} from "./scan.ts";
import { addressRows } from "./addressRows.ts";

function report(origin = "https://example.test", authentication: unknown = "none") {
  return {
    settings: { hsts: null, nosniff: null, framing: null, facts: [] },
    http3Probe: "notTested",
    authentication,
    origin,
    httpStatus: 200,
    redirectsFollowed: 0,
    redirectStopped: false,
    headerCount: 1,
    elapsedMs: 12,
    findings: checkIds.map((id) => ({
      id,
      status: id === "https" ? "warning" : "pass",
      titleKey: `check.${id}`,
      detailKey: "detail.redirectStopped",
      guidanceKey: "guidance.redirect",
    })),
  };
}

interface Spec {
  address: string;
  origin?: string;
  authentication?: string;
  failure?: unknown;
}

/** The same construction as the Rust import contract that reads these cases. */
function build(authentication: string, specs: readonly Spec[]) {
  return {
    schemaVersion: 3,
    authentication,
    entries: specs.map((spec) => ({
      address: spec.address,
      ...(spec.origin === undefined
        ? {}
        : { report: report(spec.origin, spec.authentication ?? authentication) }),
      ...(spec.failure === undefined ? {} : { failure: spec.failure }),
    })),
  };
}

test("saved scans open in the same shapes the Rust reader accepts", () => {
  assert.ok(cases.filter((c) => !c.valid).length >= 25);
  for (const c of cases) {
    assert.equal(isScanRun(build(c.authentication, c.entries as Spec[])), c.valid, c.name);
  }
  const good = build("none", [
    { address: "https://example.test/", origin: "https://example.test" },
  ]);
  for (const schemaVersion of [1, 2, 4, "3", null, undefined])
    assert.equal(isScanRun({ ...good, schemaVersion }), false, String(schemaVersion));
  assert.equal(isScanRun({ ...good, authentication: "cookie" }), false);
  assert.equal(isScanRun({ ...good, entries: {} }), false);
  assert.equal(isScanRun({ ...good, futureField: true }), true);
  const long = `https://example.test/${"a".repeat(4096)}`;
  assert.equal(
    isScanRun(build("none", [{ address: long, origin: "https://example.test" }])),
    false,
  );
  const many = (count: number) =>
    build(
      "none",
      Array.from({ length: count }, (_, n) => ({
        address: `https://example.test/${n}`,
        origin: "https://example.test",
      })),
    );
  assert.equal(isScanRun(many(maxScanAddresses)), true);
  assert.equal(isScanRun(many(maxScanAddresses + 1)), false);
});

test("a scan names its failures, final origins and the groups present", () => {
  const scan = build("none", [
    { address: "http://example.test/", origin: "https://example.test" },
    { address: "https://example.test/a", failure: { key: "error.timeout" } },
  ]) as unknown as ScanRun;
  assert.ok(isScanRun(scan));
  assert.equal(scanFailures(scan), 1);
  assert.equal(finalOrigin(scan.entries[0]!), "https://example.test");
  assert.equal(finalOrigin(scan.entries[1]!), undefined);
  const counts = (statuses: readonly FindingStatus[]) =>
    presentGroups(statuses.map((status) => ({ status }))).map(({ group, count }) => [
      group.key,
      count,
    ]);
  // Problems first, like the result, and the statuses that need nothing count together.
  assert.deepEqual(counts(scan.entries[0]!.report!.findings.map((f) => f.status)), [
    ["warning", 1],
    ["pass", checkIds.length - 1],
  ]);
  assert.deepEqual(counts(["pass", "info", "notApplicable", "review", "info"]), [
    ["review", 1],
    ["pass", 1],
    ["folded", 3],
  ]);
  assert.deepEqual(counts([]), []);
});

test("address rows keep their identity, the limit and at least one field", () => {
  const rows = addressRows();
  let list = rows.initial();
  assert.equal(list.length, 1);
  list = rows.add(rows.set(list, 0, " https://a.test "));
  list = rows.add(list);
  list = rows.set(list, 2, "https://c.test");
  const keys = list.map((row) => row.key);
  assert.equal(new Set(keys).size, 3);
  // Blank rows are left out, and every address keeps its place on screen.
  assert.deepEqual(rows.filled(list), [
    { url: "https://a.test", position: 1 },
    { url: "https://c.test", position: 3 },
  ]);
  const removed = rows.remove(list, 1);
  assert.deepEqual(
    removed.map((row) => row.key),
    [keys[0], keys[2]],
  );
  assert.equal(rows.remove(rows.initial(), 0).length, 1);
  let full = rows.initial();
  while (full.length < maxScanAddresses) full = rows.add(full);
  assert.equal(rows.add(full).length, maxScanAddresses);
});

test("an address takes the place of the one it stands for, then a blank field, then a new one", () => {
  const rows = addressRows();
  const old = "https://www.shop.test/";
  const to = "https://shop.test/";
  const urls = (list: ReturnType<typeof rows.replace>) => list?.map((row) => row.url);
  // A report leaves out the query, and a field may hold one.
  const list = rows.from(["https://a.test/", "https://www.shop.test/?id=1", "https://b.test/"]);
  const replaced = rows.replace(list, old, to);
  assert.deepEqual(urls(replaced), ["https://a.test/", to, "https://b.test/"]);
  assert.equal(replaced![1]!.key, list[1]!.key);
  assert.deepEqual(urls(rows.replace(rows.initial(), old, to)), [to]);
  const changed = rows.from(["https://a.test/", "not an address"]);
  assert.deepEqual(urls(rows.replace(changed, old, to)), ["https://a.test/", "not an address", to]);
  const full = rows.from(Array.from({ length: maxScanAddresses }, (_, n) => `https://p.test/${n}`));
  assert.equal(rows.replace(full, old, to), null);
});

test("a pasted list fills rows after the field, skipping comments, up to the limit", () => {
  const rows = addressRows();
  const list = rows.set(rows.add(rows.initial()), 1, "https://kept.test");
  assert.equal(rows.paste(list, 0, "https://one.test/a"), null);
  assert.equal(rows.paste(list, 0, "\n# only a comment\n\n"), null);
  const pasted = rows.paste(
    list,
    0,
    "https://a.test\r\n\r\n# skip\n  https://b.test  \rhttps://c.test\n",
  )!;
  assert.deepEqual(
    pasted.rows.map((row) => row.url),
    ["https://a.test", "https://b.test", "https://c.test", "https://kept.test"],
  );
  assert.equal(pasted.rows[0]!.key, list[0]!.key);
  assert.equal(pasted.truncated, false);
  const lines = Array.from({ length: maxScanAddresses + 5 }, (_, n) => `https://p.test/${n}`);
  const long = rows.paste(list, 1, lines.join("\n"))!;
  assert.equal(long.rows.length, maxScanAddresses);
  assert.equal(long.truncated, true);
  assert.equal(long.rows[0]!.url, "");
  assert.equal(long.rows.at(-1)!.url, `https://p.test/${maxScanAddresses - 2}`);
});

const warning: Finding = {
  id: "https",
  status: "warning",
  titleKey: "check.https",
  detailKey: "detail.redirectStopped",
  guidanceKey: "guidance.redirect",
};

function reports(newWarnings: number): ReportComparison {
  const context = report() as unknown as ReportComparison["first"];
  return {
    first: context,
    second: context,
    contextDiffers: false,
    compared: checkIds.length,
    changes: newWarnings
      ? [{ first: { ...warning, status: "pass" }, second: warning, newWarning: true }]
      : [],
    newWarnings,
    repeatedWarnings: 0,
  };
}

test("a scan comparison adds up its addresses and keeps each case apart", () => {
  const a = "https://example.test/a";
  const valid: ScanComparison = {
    entries: [
      {
        first: { address: a },
        second: { address: a },
        reports: reports(1),
        unmatchedWarnings: [],
        newWarnings: 1,
      },
      { first: { address: "https://example.test/old" }, unmatchedWarnings: [], newWarnings: 0 },
      {
        first: { address: "https://example.test/down", failure: "error.timeout" },
        second: { address: "https://example.test/down" },
        unmatchedWarnings: [warning],
        newWarnings: 1,
      },
    ],
    newWarnings: 2,
    repeatedWarnings: 0,
  };
  assert.ok(isScanComparison(valid));
  const broken: [string, unknown][] = [
    ["sum", { ...valid, newWarnings: 1 }],
    ["empty", { ...valid, entries: [] }],
    ["no side", { ...valid, entries: [{ unmatchedWarnings: [], newWarnings: 0 }] }],
    [
      "reports for a failure",
      {
        ...valid,
        entries: [
          { ...valid.entries[2], reports: reports(0), unmatchedWarnings: [], newWarnings: 0 },
        ],
        newWarnings: 0,
      },
    ],
    [
      "missing reports",
      {
        ...valid,
        entries: [
          { first: { address: a }, second: { address: a }, unmatchedWarnings: [], newWarnings: 0 },
        ],
        newWarnings: 0,
      },
    ],
    [
      "unmatched pass",
      {
        ...valid,
        entries: [
          {
            second: { address: a },
            unmatchedWarnings: [{ ...warning, status: "pass" }],
            newWarnings: 1,
          },
        ],
        newWarnings: 1,
      },
    ],
    [
      "bad address",
      {
        ...valid,
        entries: [
          { first: { address: "https://example.test/?q" }, unmatchedWarnings: [], newWarnings: 0 },
        ],
        newWarnings: 0,
      },
    ],
  ];
  for (const [name, value] of broken) assert.equal(isScanComparison(value), false, name);
});

test("scan texts exist in both languages with the same placeholders", () => {
  const dictionaries: Record<string, string>[] = [en, pl];
  const keys = Object.keys(en).filter(
    (key) =>
      key.startsWith("scan.") || key.startsWith("error.address") || key === "compare.addresses",
  );
  assert.ok(keys.length >= 25);
  for (const key of keys) {
    const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    for (const dictionary of dictionaries) {
      assert.ok(Object.hasOwn(dictionary, key), key);
      assert.deepEqual(
        placeholders(dictionary[key]!),
        placeholders(en[key as keyof typeof en]),
        key,
      );
    }
  }
});
