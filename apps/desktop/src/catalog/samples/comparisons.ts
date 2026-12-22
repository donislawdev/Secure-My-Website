import { address, fixedReport, liveReport, noWarnings } from "./reports.ts";
import type { Report, ReportComparison } from "../../model.ts";
import type { ScanComparison } from "../../scan.ts";

/** Fixture pairs. In the app the engine decides which warnings are new. */
function comparisonOf(older: Report, newer: Report): ReportComparison {
  const changes = older.findings.flatMap((first) => {
    const second = newer.findings.find((f) => f.id === first.id);
    if (!second || second.status === first.status) return [];
    return [{ first, second, newWarning: second.status === "warning" }];
  });
  const warnings = newer.findings.filter((f) => f.status === "warning").length;
  const newWarnings = changes.filter((c) => c.newWarning).length;
  const context = (report: Report) =>
    [report.origin, report.httpStatus, report.httpVersion, report.authentication].join(" ");
  return {
    first: older,
    second: newer,
    contextDiffers: context(older) !== context(newer),
    compared: older.findings.length,
    changes,
    newWarnings,
    repeatedWarnings: warnings - newWarnings,
  };
}

function singleComparison(older: Report, newer: Report): ScanComparison {
  const reports = comparisonOf(older, newer);
  return {
    entries: [
      {
        first: { address: address(older) },
        second: { address: address(newer) },
        reports,
        unmatchedWarnings: [],
        newWarnings: reports.newWarnings,
      },
    ],
    newWarnings: reports.newWarnings,
    repeatedWarnings: reports.repeatedWarnings,
  };
}

/** Two saved reports side by side. */
export const comparison = singleComparison(liveReport, fixedReport);

/** A scan beside a saved report, which goes first. */
export const auditComparison = singleComparison(fixedReport, liveReport);

/** The same pages compared with a baseline that listed other pages. */
export const scanComparison: ScanComparison = (() => {
  const changed = comparisonOf(liveReport, { ...liveReport, ...noWarnings });
  const warnings = liveReport.findings.filter((finding) => finding.status === "warning");
  return {
    entries: [
      {
        first: { address: address(liveReport) },
        second: { address: address(liveReport) },
        reports: changed,
        unmatchedWarnings: [],
        newWarnings: changed.newWarnings,
      },
      { first: { address: address(liveReport, "/old") }, unmatchedWarnings: [], newWarnings: 0 },
      {
        first: { address: address(liveReport, "/status") },
        second: { address: address(liveReport, "/status"), failure: "error.timeout" },
        unmatchedWarnings: [],
        newWarnings: 0,
      },
      {
        second: { address: address(liveReport, "/account") },
        unmatchedWarnings: warnings,
        newWarnings: warnings.length,
      },
    ],
    newWarnings: changed.newWarnings + warnings.length,
    repeatedWarnings: changed.repeatedWarnings,
  };
})();
