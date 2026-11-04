import assert from "node:assert/strict";
import { test } from "node:test";
import { isReport } from "./model.ts";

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
    findings: ["https", "hsts", "csp", "nosniff", "referrer", "framing", "permissions", "cors"].map(
      (id) => ({
        id,
        status: "review",
        titleKey: `check.${id}`,
        detailKey: "detail.redirectStopped",
        guidanceKey: "guidance.redirect",
      }),
    ),
  };
}

test("the desktop accepts version 3 guidance and ignores additional fields", () => {
  const value = report();
  assert.equal(isReport(value), true);
  assert.equal(isReport({ ...value, futureMetadata: true }), true);
  value.findings.forEach((f) => Object.assign(f, { futureField: true }));
  assert.equal(isReport(value), true);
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
