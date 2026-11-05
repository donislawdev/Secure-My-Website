import en from "../../../resources/en.json" with { type: "json" };
export const statuses = ["pass", "warning", "review", "info", "notApplicable"] as const;
export type FindingStatus = (typeof statuses)[number];
export type StatusFilter = "all" | FindingStatus;
const findingIds = [
  "https",
  "hsts",
  "csp",
  "nosniff",
  "referrer",
  "framing",
  "permissions",
  "cors",
];

function isOrigin(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 4096) return false;
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:") && url.origin === value;
  } catch {
    return false;
  }
}
export interface Finding {
  id: string;
  status: FindingStatus;
  titleKey: string;
  detailKey: string;
  guidanceKey: string;
}
export interface ResponseContext {
  authentication: "none" | "bearer";
  origin: string;
  httpStatus: number;
  redirectsFollowed: number;
  redirectStopped: boolean;
}
export interface Report extends ResponseContext {
  schemaVersion: 3;
  headerCount: number;
  elapsedMs: number;
  findings: Finding[];
}

export function countFindingsByStatus(findings: readonly Finding[]): Record<FindingStatus, number> {
  const counts = { pass: 0, warning: 0, review: 0, info: 0, notApplicable: 0 };
  for (const finding of findings) counts[finding.status]++;
  return counts;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isResponseContext(r: unknown): r is ResponseContext {
  if (!isRecord(r)) return false;
  return (
    (r.authentication === "none" || r.authentication === "bearer") &&
    isOrigin(r.origin) &&
    typeof r.httpStatus === "number" &&
    Number.isInteger(r.httpStatus) &&
    r.httpStatus >= 100 &&
    r.httpStatus <= 599 &&
    typeof r.redirectStopped === "boolean" &&
    typeof r.redirectsFollowed === "number" &&
    Number.isInteger(r.redirectsFollowed) &&
    r.redirectsFollowed >= 0 &&
    r.redirectsFollowed <= 5 &&
    (r.authentication !== "bearer" || (r.origin.startsWith("https:") && r.redirectsFollowed === 0))
  );
}

function isFinding(a: unknown): a is Finding {
  return (
    isRecord(a) &&
    typeof a.id === "string" &&
    findingIds.includes(a.id) &&
    typeof a.status === "string" &&
    (statuses as readonly string[]).includes(a.status) &&
    typeof a.titleKey === "string" &&
    a.titleKey === `check.${a.id}` &&
    Object.hasOwn(en, a.titleKey) &&
    typeof a.detailKey === "string" &&
    a.detailKey.startsWith("detail.") &&
    Object.hasOwn(en, a.detailKey) &&
    typeof a.guidanceKey === "string" &&
    a.guidanceKey.startsWith("guidance.") &&
    Object.hasOwn(en, a.guidanceKey)
  );
}

export function isReport(r: unknown): r is Report {
  if (!isRecord(r) || !isResponseContext(r)) return false;
  return (
    r.schemaVersion === 3 &&
    typeof r.headerCount === "number" &&
    Number.isInteger(r.headerCount) &&
    r.headerCount >= 0 &&
    r.headerCount <= 128 &&
    typeof r.elapsedMs === "number" &&
    Number.isSafeInteger(r.elapsedMs) &&
    r.elapsedMs >= 0 &&
    Array.isArray(r.findings) &&
    r.findings.length === 8 &&
    r.findings.every(isFinding) &&
    new Set(r.findings.map((f) => f.id)).size === 8
  );
}

export interface ReportComparison {
  first: ResponseContext;
  second: ResponseContext;
  contextDiffers: boolean;
  changes: { first: Finding; second: Finding }[];
}

export function isReportComparison(r: unknown): r is ReportComparison {
  return (
    isRecord(r) &&
    isResponseContext(r.first) &&
    isResponseContext(r.second) &&
    typeof r.contextDiffers === "boolean" &&
    Array.isArray(r.changes) &&
    r.changes.length <= findingIds.length &&
    r.changes.every(
      (c: unknown) =>
        isRecord(c) && isFinding(c.first) && isFinding(c.second) && c.first.id === c.second.id,
    ) &&
    new Set(r.changes.map((c) => c.first.id)).size === r.changes.length
  );
}

export function authenticationContextKey(report: Report): string {
  if (report.authentication === "none") return "auth.anonymousContext";
  if (report.httpStatus === 401) return "auth.unauthorized";
  if (report.httpStatus === 403) return "auth.forbidden";
  return "auth.bearerContext";
}
