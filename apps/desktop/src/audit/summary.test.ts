import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../../resources/en.json" with { type: "json" };
import pl from "../../../../resources/pl.json" with { type: "json" };
import cases from "../../../../crates/header-audit/tests/fixtures/summary-cases.json" with { type: "json" };
import { checkIds } from "../checks.ts";
import { statuses, type Finding, type FindingStatus } from "../model.ts";
import { byPriority, statusGroups } from "./status.ts";
import { summary } from "./summary.ts";

function isStatus(value: string): value is FindingStatus {
  return (statuses as readonly string[]).includes(value);
}

function findings(rows: readonly (readonly string[])[]): Finding[] {
  return rows.map((row) => {
    const [id = "", status = "", detailKey = ""] = row;
    assert.equal(row.length, 3, "a finding is [check, status, result]");
    assert.ok((checkIds as readonly string[]).includes(id), `unknown check ${id}`);
    assert.ok(isStatus(status), `unknown status ${status}`);
    assert.ok(detailKey in en, `unknown result ${detailKey}`);
    return { id, status, titleKey: `check.${id}`, detailKey, guidanceKey: "guidance.https" };
  });
}

// The Rust reports run the same cases (render/summary.rs).
test("the summary and the order match the shared cases", () => {
  assert.ok(cases.length >= 6);
  for (const spec of cases) {
    const report = {
      redirectStopped: "redirectStopped" in spec ? spec.redirectStopped : false,
      httpStatus: spec.httpStatus,
      findings: findings(spec.findings),
    };
    assert.deepEqual(
      byPriority(report.findings).map((f) => f.id),
      spec.order,
      spec.name,
    );
    const accepted: readonly string[] = "acceptedChecks" in spec ? spec.acceptedChecks : [];
    const result = summary(report, (f) => accepted.includes(f.id));
    assert.equal(result.sentenceKey, spec.sentence, spec.name);
    assert.equal(result.tone, spec.tone, spec.name);
    assert.deepEqual(
      result.startWith.map((f) => f.id),
      spec.startWith,
      spec.name,
    );
    assert.equal(result.accepted, "accepted" in spec ? spec.accepted : 0, spec.name);
    assert.equal(
      result.warnings,
      report.findings.filter((f) => f.status === "warning").length,
      spec.name,
    );
  }
  assert.ok(
    cases.some((spec) => "accepted" in spec && spec.startWith.length === 0),
    "a shared case accepts every warning",
  );
});

test("every summary sentence has text in both languages", () => {
  const sentences = new Set(cases.map((spec) => spec.sentence));
  for (const key of ["summary.fix", "summary.minor", "summary.review", "summary.good"]) {
    assert.ok(sentences.has(key), `no shared case reaches ${key}`);
  }
  for (const key of [...sentences, "summary.startWith"]) {
    assert.ok(key in en && key in pl, `missing text ${key}`);
  }
});

test("the groups of a list hold every status once, the folded one last", () => {
  const grouped = statusGroups.flatMap((group) => group.statuses);
  assert.deepEqual([...grouped].sort(), [...statuses].sort());
  assert.deepEqual(
    statusGroups.map((group) => group.folded),
    [false, false, false, true],
  );
  assert.deepEqual(statusGroups.at(-1)?.statuses, ["info", "notApplicable"]);
});
