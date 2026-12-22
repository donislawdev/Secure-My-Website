import { seriousWeight, startWithCount, weightOf } from "../checks.ts";
import type { Finding, FindingStatus, Report } from "../model.ts";
import { byPriority } from "./status.ts";

/**
 * The answer at the top of a result: one sentence that says whether the site is
 * in order, and the warnings to fix first. Mirrors render/summary.rs, and both run
 * the cases in crates/header-audit/tests/fixtures/summary-cases.json.
 */
export interface Summary {
  sentenceKey: string;
  /** The status whose glyph and colour the sentence wears. */
  tone: FindingStatus;
  /** The most serious warnings the project does not accept, at most a few. */
  startWith: Finding[];
  /** Every warning of the report. */
  warnings: number;
  /**
   * Warnings the project accepts. The sentence still counts them, because the page
   * still has them, but none is suggested to start with.
   */
  accepted: number;
}

/*
 * A result the audit could not judge is worth a look, never in order, so the
 * sentence about it wears the review glyph.
 */
const tones: Record<string, FindingStatus> = {
  "summary.redirectStopped": "review",
  "summary.notModified": "review",
  "summary.fix": "warning",
  "summary.minor": "warning",
  "summary.review": "review",
  "summary.good": "pass",
};

type SummaryInput = Pick<Report, "redirectStopped" | "httpStatus" | "findings">;

/** `isAccepted` tells which warnings a project accepts. Without it, none is. */
export function summary(
  report: SummaryInput,
  isAccepted: (finding: Finding) => boolean = () => false,
): Summary {
  const warnings = byPriority(report.findings).filter((f) => f.status === "warning");
  const open = warnings.filter((f) => !isAccepted(f));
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
  return {
    sentenceKey,
    tone: tones[sentenceKey]!,
    startWith: open.slice(0, startWithCount),
    warnings: warnings.length,
    accepted: warnings.length - open.length,
  };
}
