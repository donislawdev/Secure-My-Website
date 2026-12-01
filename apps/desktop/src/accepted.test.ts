import assert from "node:assert/strict";
import { test } from "node:test";
import cases from "../../../crates/header-audit/tests/fixtures/accepted-warnings.json" with { type: "json" };
import {
  checkDraft,
  hasRoomFor,
  isAcceptedList,
  judge,
  maxAcceptedWarnings,
  maxReasonChars,
  reviewScan,
  todayUtc,
  validDate,
  validReason,
  withAccepted,
  type AcceptedWarning,
} from "./accepted.ts";
import type { FindingStatus } from "./model.ts";
import type { ScanRun } from "./scan.ts";

const accepted = cases.accepted as AcceptedWarning[];

test("the shared cases are judged as the engine judges them", () => {
  for (const item of cases.judgements) {
    const finding = {
      id: item.check,
      status: item.status as FindingStatus,
      detailKey: item.detail,
    };
    const found = judge(accepted, item.page, finding, cases.today);
    assert.deepEqual(
      found && { index: found.index, verdict: found.verdict },
      item.expect,
      item.name,
    );
  }
});

test("reasons and last days follow the engine's rules", () => {
  for (const reason of cases.reasons.valid) assert.ok(validReason(reason.trim()), reason);
  for (const reason of cases.reasons.invalid) {
    assert.equal(validReason(reason.trim()), false, JSON.stringify(reason));
  }
  assert.ok(validReason("x".repeat(maxReasonChars)));
  assert.ok(validReason("\u{6771}".repeat(maxReasonChars)));
  assert.equal(validReason("x".repeat(maxReasonChars + 1)), false);
  for (const date of cases.dates.valid) assert.ok(validDate(date), date);
  for (const date of cases.dates.invalid) assert.equal(validDate(date), false, date);
  assert.equal(todayUtc(new Date("2026-12-01T23:30:00-02:00")), "2026-12-02");
});

function scan(entries: { address: string; warnings?: [string, string][] }[]): ScanRun {
  return {
    schemaVersion: 3,
    authentication: "none",
    entries: entries.map(({ address, warnings }) =>
      warnings
        ? {
            address,
            report: {
              findings: warnings.map(([id, detailKey]) => ({
                id,
                status: "warning",
                titleKey: `check.${id}`,
                detailKey,
                guidanceKey: "guidance.https",
              })),
            },
          }
        : { address, failure: { key: "error.timeout" } },
    ),
  } as unknown as ScanRun;
}

test("a review counts accepted, ended and unused warnings like the engine", () => {
  const list: AcceptedWarning[] = [
    { check: "hsts", detail: "detail.hstsMissing", reason: "a" },
    { check: "csp", detail: "detail.cspInline", reason: "b", lastDay: "2026-11-30" },
    {
      check: "framing",
      detail: "detail.framingMissing",
      address: "https://shop.test/a",
      reason: "c",
    },
    {
      check: "nosniff",
      detail: "detail.nosniffMissing",
      address: "https://shop.test/down",
      reason: "d",
    },
  ];
  const run = scan([
    {
      address: "https://shop.test/",
      warnings: [
        ["hsts", "detail.hstsMissing"],
        ["csp", "detail.cspInline"],
        ["framing", "detail.framingMissing"],
      ],
    },
    { address: "https://shop.test/a", warnings: [["hsts", "detail.hstsMissing"]] },
    { address: "https://shop.test/down" },
  ]);
  assert.deepEqual(reviewScan(list, run, "2026-12-01"), {
    warnings: 4,
    accepted: 2,
    ended: [1],
    unused: [2],
  });
  assert.equal(reviewScan(list, run, "2026-11-30").accepted, 3);
});

test("accepting a warning again replaces the one that covered it", () => {
  const old: AcceptedWarning = {
    check: "hsts",
    detail: "detail.hstsMissing",
    address: "https://shop.test/",
    reason: "old",
    lastDay: "2026-11-30",
  };
  const other: AcceptedWarning = { check: "csp", detail: "detail.cspInline", reason: "kept" };
  const everywhere: AcceptedWarning = {
    check: "hsts",
    detail: "detail.hstsMissing",
    reason: "new",
  };
  assert.deepEqual(withAccepted([old, other], everywhere), [other, everywhere]);
  const page = { ...everywhere, address: "https://shop.test/a" };
  assert.deepEqual(withAccepted([old, other], page), [old, other, page]);
  const full = Array.from({ length: maxAcceptedWarnings }, (_, index) => ({
    ...other,
    address: `https://shop.test/${index}`,
  }));
  assert.equal(hasRoomFor(full, everywhere), false);
  assert.equal(hasRoomFor(full, other), true);
});

test("the accept form names each problem and adds nothing until it is solved", () => {
  const finding = { id: "hsts", detailKey: "detail.hstsMissing" };
  const page = "https://shop.test/a";
  const draft = {
    reason: "  Known.  ",
    scope: "page" as const,
    lastDay: "",
    lastDayComplete: true,
  };
  assert.deepEqual(checkDraft(draft, finding, page, [], "2026-12-01"), {
    item: { check: "hsts", detail: "detail.hstsMissing", reason: "Known.", address: page },
  });
  assert.deepEqual(
    checkDraft(
      { ...draft, scope: "every", lastDay: "2026-12-01" },
      finding,
      page,
      [],
      "2026-12-01",
    ),
    {
      item: {
        check: "hsts",
        detail: "detail.hstsMissing",
        reason: "Known.",
        lastDay: "2026-12-01",
      },
    },
  );
  const errors = (changed: Partial<typeof draft>, list: AcceptedWarning[] = []) => {
    const result = checkDraft({ ...draft, ...changed }, finding, page, list, "2026-12-01");
    return "errors" in result ? result.errors : null;
  };
  assert.deepEqual(errors({ reason: " " }), { reason: "accepted.reasonMissing" });
  assert.deepEqual(errors({ reason: "two\nlines" }), { reason: "accepted.reasonMissing" });
  assert.deepEqual(errors({ lastDayComplete: false }), { lastDay: "accepted.lastDayInvalid" });
  assert.deepEqual(errors({ lastDay: "2026-02-30" }), { lastDay: "accepted.lastDayInvalid" });
  assert.deepEqual(errors({ lastDay: "2026-11-30" }), { lastDay: "accepted.lastDayPast" });
  const full = Array.from({ length: maxAcceptedWarnings }, (_, index) => ({
    check: "csp",
    detail: "detail.cspInline",
    address: `https://shop.test/${index}`,
    reason: "x",
  }));
  assert.deepEqual(errors({}, full), { limit: "accepted.limit" });
});

test("only the shape the engine writes is taken from an opened project", () => {
  assert.ok(isAcceptedList(accepted));
  assert.ok(isAcceptedList([]));
  for (const broken of [
    null,
    {},
    [{ ...accepted[0], extra: 1 }],
    [{ ...accepted[0], reason: 7 }],
    [{ ...accepted[0], lastDay: null }],
    Array(maxAcceptedWarnings + 1).fill(accepted[0]),
  ]) {
    assert.equal(isAcceptedList(broken), false, JSON.stringify(broken));
  }
});
