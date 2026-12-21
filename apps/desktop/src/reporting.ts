import { factRow, listRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { isCount, isRecord } from "./savedValues.ts";

/** Mirrors ReportSource in rules/reporting.rs, with the header each one names. */
const reportHeaders = {
  csp: "Content-Security-Policy",
  cspReportOnly: "Content-Security-Policy-Report-Only",
  coop: "Cross-Origin-Opener-Policy",
  coopReportOnly: "Cross-Origin-Opener-Policy-Report-Only",
  coep: "Cross-Origin-Embedder-Policy",
  coepReportOnly: "Cross-Origin-Embedder-Policy-Report-Only",
  integrityPolicy: "Integrity-Policy",
  integrityPolicyReportOnly: "Integrity-Policy-Report-Only",
  nel: "NEL",
} as const;

/** Where the page asks browsers to send reports. */
export interface Reporting {
  endpoints: string[];
  insecureEndpoints: string[];
  endpointsUnreadable: boolean;
  legacyGroups: string[];
  targets: { source: keyof typeof reportHeaders; name: string }[];
  otherTargets: number;
  reportUri: number;
  reportUriInsecure: number;
  truncated: boolean;
}

/** Mirrors MAX_NAMES in rules/reporting.rs. */
const maxNames = 16;

const isReportName = (value: unknown) => typeof value === "string" && /^[!-~]{1,64}$/.test(value);

const isShortList = (value: unknown, isItem: (item: unknown) => boolean) =>
  Array.isArray(value) && value.length <= maxNames && value.every(isItem);

const isTarget = (value: unknown) =>
  isRecord(value) &&
  typeof value.source === "string" &&
  Object.hasOwn(reportHeaders, value.source) &&
  isReportName(value.name);

export function isReporting(value: unknown): value is Reporting {
  if (!isRecord(value)) return false;
  const { reportUri, reportUriInsecure } = value;
  return (
    isShortList(value.endpoints, isReportName) &&
    isShortList(value.insecureEndpoints, isReportName) &&
    isShortList(value.legacyGroups, isReportName) &&
    typeof value.endpointsUnreadable === "boolean" &&
    typeof value.truncated === "boolean" &&
    isShortList(value.targets, isTarget) &&
    isCount(value.otherTargets) &&
    isCount(reportUri) &&
    isCount(reportUriInsecure) &&
    reportUriInsecure <= reportUri
  );
}

/** Where a target's reports go, as browsers resolve its name. */
function targetState(reporting: Reporting, { source, name }: Reporting["targets"][number]) {
  const nel = source === "nel";
  if (!nel && reporting.endpoints.includes(name)) return "reporting.stateEndpoint";
  if (reporting.legacyGroups.includes(name)) return "reporting.stateLegacy";
  if (!nel && reporting.insecureEndpoints.includes(name)) return "reporting.stateInsecure";
  return "reporting.stateMissing";
}

function targetRows(reporting: Reporting, t: Translate): FactRow[] {
  if (reporting.targets.length === 0) return [];
  const targets = reporting.targets.map((target) =>
    fill(t("reporting.target"), {
      header: reportHeaders[target.source],
      name: target.name,
      state: t(targetState(reporting, target)),
    }),
  );
  return [factRow("reporting.targets", targets.join("; "), t)];
}

export function reportingRows(reporting: Reporting, t: Translate): FactRow[] {
  const { endpoints, insecureEndpoints, legacyGroups, otherTargets, reportUri } = reporting;
  const rows = [
    ...listRow("reporting.endpoints", endpoints, t),
    ...listRow("reporting.insecureEndpoints", insecureEndpoints, t),
  ];
  if (reporting.endpointsUnreadable) {
    rows.push(factRow("reporting.unreadable", t("reporting.unreadableValue"), t));
  }
  rows.push(...listRow("reporting.legacyGroups", legacyGroups, t), ...targetRows(reporting, t));
  if (otherTargets > 0) rows.push(factRow("reporting.otherTargets", String(otherTargets), t));
  if (reportUri > 0) {
    const counts = { count: reportUri, insecure: reporting.reportUriInsecure };
    rows.push(factRow("reporting.reportUri", fill(t("reporting.reportUriCounts"), counts), t));
  }
  return rows;
}
