import assert from "node:assert/strict";
import { test } from "node:test";
import cases from "../../../../crates/header-audit/tests/fixtures/scan-differences.json" with { type: "json" };
import { checkIds } from "../checks.ts";
import { type Finding, type FindingStatus } from "../model.ts";
import type { ScanRun } from "../scan.ts";
import { scanDifferences } from "./differences.ts";

/** Only the findings matter here, listed in the order of the audit like a real report. */
function scanOf(entries: readonly (Record<string, string> | null)[]): ScanRun {
  return {
    schemaVersion: 3,
    authentication: "none",
    entries: entries.map((statuses, index) => {
      const address = `https://shop.test/${index}`;
      if (!statuses) return { address, failure: { key: "error.timeout" } };
      const findings: Finding[] = checkIds
        .filter((id) => id in statuses)
        .map((id) => ({
          id,
          status: statuses[id] as FindingStatus,
          titleKey: `check.${id}`,
          detailKey: "detail.https",
          guidanceKey: "guidance.https",
        }));
      return { address, report: { findings } };
    }),
  } as unknown as ScanRun;
}

// The Rust renderers run the same cases (render/differences.rs).
test("scan differences match the shared cases", () => {
  assert.ok(cases.length >= 8);
  for (const testCase of cases) {
    const found = scanDifferences(scanOf(testCase.entries))?.map((difference) => ({
      id: difference.id,
      groups: difference.groups.map(({ group, positions }) => [group.key, positions]),
    }));
    assert.deepEqual(found ?? null, testCase.differences, testCase.name);
  }
});

test("a difference names the check by its own title", () => {
  const found = scanDifferences(scanOf([{ hsts: "pass" }, { hsts: "warning" }]));
  assert.equal(found?.[0]?.titleKey, "check.hsts");
});
