import fixture from "../fixture-report.json" with { type: "json" };
import { summary } from "../../audit/summary.ts";
import { isReport, statuses, type Finding, type Report } from "../../model.ts";
import type { ScanRun } from "../../scan.ts";

if (!isReport(fixture)) throw new Error("The catalogue fixture is not a valid report");
export const liveReport: Report = fixture;

/** The same synthetic site after fixes: most checks changed, one response context differs. */
export const fixedReport: Report = {
  ...liveReport,
  origin: "https://staging.shop.example.test",
  httpVersion: "HTTP/2",
  http3Probe: "confirmed",
  authentication: "bearer",
  httpStatus: 401,
  redirectsFollowed: 1,
  findings: liveReport.findings.map((finding): Finding => {
    switch (finding.id) {
      case "https":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.https",
          guidanceKey: "guidance.https",
        };
      case "hsts":
        return {
          ...finding,
          status: "warning",
          detailKey: "detail.hstsMissing",
          guidanceKey: "guidance.hsts",
        };
      case "cors":
        return {
          ...finding,
          status: "info",
          detailKey: "detail.corsMissing",
          guidanceKey: "guidance.cors",
        };
      case "cookies":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.cookies",
          guidanceKey: "guidance.cookies",
        };
      case "cache":
        return {
          ...finding,
          status: "notApplicable",
          detailKey: "detail.cacheRefused",
          guidanceKey: "guidance.cacheRefused",
        };
      case "legacy":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.legacyXssOff",
          guidanceKey: "guidance.legacyXssOff",
        };
      case "isolation":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.isolationIsolated",
          guidanceKey: "guidance.isolationOpener",
        };
      default:
        return finding;
    }
  }),
};

/** A saved report that set no cookies, named no software and sent no outdated header, opened read only. */
const {
  cookies: _noCookies,
  disclosure: _noDisclosure,
  legacy: _noLegacy,
  ...settingsWithoutLists
} = liveReport.settings;
const emptyLists: Record<string, Pick<Finding, "status" | "detailKey" | "guidanceKey">> = {
  cookies: {
    status: "notApplicable",
    detailKey: "detail.cookiesNone",
    guidanceKey: "guidance.cookiesNone",
  },
  disclosure: {
    status: "pass",
    detailKey: "detail.disclosureNone",
    guidanceKey: "guidance.disclosureNone",
  },
  legacy: {
    status: "pass",
    detailKey: "detail.legacyNone",
    guidanceKey: "guidance.legacyNone",
  },
};
export const savedReport: Report = {
  ...fixedReport,
  redirectStopped: true,
  settings: {
    ...settingsWithoutLists,
    redirectTo: "https://login.shop.example.test/start",
  },
  findings: fixedReport.findings.map((finding) => ({ ...finding, ...emptyLists[finding.id] })),
};

/** An address that moved to another site, checked without a token. */
export const movedReport: Report = {
  ...savedReport,
  authentication: "none",
  httpStatus: 301,
  settings: { ...settingsWithoutLists, redirectTo: "https://www.shop.example.test/" },
};

export const noWarnings: Pick<Report, "findings"> = {
  findings: liveReport.findings.map((finding) =>
    finding.status === "warning"
      ? { ...finding, status: "pass", detailKey: "detail.https", guidanceKey: "guidance.https" }
      : finding,
  ),
};

/**
 * One summary per sentence, from the shared fixtures and the smallest reports that
 * reach the rest, then the first with one warning and with every warning accepted.
 */
const nosniffWarning: Finding = {
  id: "nosniff",
  status: "warning",
  titleKey: "check.nosniff",
  detailKey: "detail.nosniffMissing",
  guidanceKey: "guidance.nosniff",
};
export const verdicts = [
  summary(liveReport),
  summary({ redirectStopped: false, httpStatus: 200, findings: [nosniffWarning] }),
  summary({ ...liveReport, ...noWarnings }),
  summary({ redirectStopped: false, httpStatus: 200, findings: [] }),
  summary(savedReport),
  summary({ redirectStopped: false, httpStatus: 304, findings: [] }),
  summary(liveReport, (f) => f.id === "cookies"),
  summary(liveReport, (f) => f.status === "warning"),
];

export const address = (report: Report, path = "/") => `${report.origin}${path}`;

export function warningOf(id: string): Finding {
  const finding = liveReport.findings.find((item) => item.id === id);
  if (finding?.status !== "warning") throw new Error(`The catalogue fixture has no ${id} warning`);
  return finding;
}

export function scanOf(report: Report): ScanRun {
  return {
    schemaVersion: 3,
    authentication: report.authentication,
    entries: [{ address: address(report), report }],
  };
}

/** Several pages of one site: two checked, one that timed out and one with a long path. */
export const longPath = `/${"very-long-path-segment/".repeat(10)}end`;

export const severalScan: ScanRun = {
  schemaVersion: 3,
  authentication: liveReport.authentication,
  entries: [
    { address: address(liveReport), report: liveReport },
    { address: address(liveReport, "/account"), report: { ...liveReport, ...noWarnings } },
    {
      // The HTTP/3 check after a failure runs only for an HTTPS address.
      address: "https://status.shop.example.test/",
      failure: { key: "error.timeout", initialOriginProbe: "unconfirmed" },
    },
    { address: address(liveReport, longPath), report: liveReport },
  ],
};

/** Two pages with the same results, so no check differs. */
export const sameScan: ScanRun = {
  ...severalScan,
  entries: [
    { address: address(liveReport), report: liveReport },
    { address: address(liveReport, "/about"), report: liveReport },
  ],
};

/** As many pages as a scan holds, every check in every group: the longest lists. */
export const spreadScan: ScanRun = {
  ...severalScan,
  entries: Array.from({ length: 20 }, (_, index) => ({
    address: address(liveReport, `/page-${index + 1}`),
    report: {
      ...liveReport,
      findings: liveReport.findings.map((finding, check) => ({
        ...finding,
        status: statuses[(index + check) % statuses.length]!,
      })),
    },
  })),
};

/** One page checked and one not, so there is nothing to compare. */
export const oneCheckedScan: ScanRun = { ...severalScan, entries: severalScan.entries.slice(1, 3) };
