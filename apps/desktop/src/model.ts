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
export interface Report {
  schemaVersion: 3;
  authentication: "none" | "bearer";
  origin: string;
  httpStatus: number;
  redirectsFollowed: number;
  redirectStopped: boolean;
  headerCount: number;
  elapsedMs: number;
  findings: Finding[];
}

export function countFindingsByStatus(findings: readonly Finding[]): Record<FindingStatus, number> {
  const counts = { pass: 0, warning: 0, review: 0, info: 0, notApplicable: 0 };
  for (const finding of findings) counts[finding.status]++;
  return counts;
}

export function isReport(value: unknown): value is Report {
  if (typeof value !== "object" || value === null) return false;
  const r = value as Record<string, unknown>;
  return (
    r.schemaVersion === 3 &&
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
    typeof r.headerCount === "number" &&
    Number.isInteger(r.headerCount) &&
    r.headerCount >= 0 &&
    r.headerCount <= 128 &&
    typeof r.elapsedMs === "number" &&
    Number.isSafeInteger(r.elapsedMs) &&
    r.elapsedMs >= 0 &&
    Array.isArray(r.findings) &&
    r.findings.length === 8 &&
    (r.authentication !== "bearer" ||
      (r.origin.startsWith("https:") && r.redirectsFollowed === 0)) &&
    new Set(r.findings.map((f: unknown) => (f as Finding | null)?.id)).size === 8 &&
    r.findings.every((f: unknown) => {
      if (typeof f !== "object" || f === null) return false;
      const a = f as Record<string, unknown>;
      return (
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
    })
  );
}

export function authenticationContextKey(report: Report): string {
  if (report.authentication === "none") return "auth.anonymousContext";
  if (report.httpStatus === 401) return "auth.unauthorized";
  if (report.httpStatus === 403) return "auth.forbidden";
  return "auth.bearerContext";
}
