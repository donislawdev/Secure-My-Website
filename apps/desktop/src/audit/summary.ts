import type { Finding, Report } from "../model.ts";
import { byPriority, seriousWeight, startWithCount, weightOf } from "./status.ts";

/**
 * The answer at the top of a result: one sentence that says whether the site is
 * in order, and the warnings to fix first. Mirrors render/summary.rs, and both run
 * the cases in crates/header-audit/tests/fixtures/summary-cases.json.
 */
export interface Summary {
  sentenceKey: string;
  startWith: Finding[];
}

type SummaryInput = Pick<Report, "redirectStopped" | "httpStatus" | "findings">;

export function summary(report: SummaryInput): Summary {
  const warnings = byPriority(report.findings).filter((f) => f.status === "warning");
  const first = warnings[0];
  // An audit that did not reach the page cannot say the page is in order.
  const sentenceKey = report.redirectStopped
    ? "summary.redirectStopped"
    : report.httpStatus === 304
      ? "summary.notModified"
      : first
        ? weightOf(first.detailKey) >= seriousWeight
          ? "summary.fix"
          : "summary.minor"
        : report.findings.some((f) => f.status === "review")
          ? "summary.review"
          : "summary.good";
  return { sentenceKey, startWith: warnings.slice(0, startWithCount) };
}
