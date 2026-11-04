import en from "../../../resources/en.json" with { type: "json" };
export type FindingStatus = "pass" | "warning" | "review" | "info" | "notApplicable";
export const statuses: readonly FindingStatus[] = [
  "pass",
  "warning",
  "review",
  "info",
  "notApplicable",
];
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
export function isReport(value: unknown): value is Report {
  if (typeof value !== "object" || value === null) return false;
  const r = value as Record<string, unknown>;
  return (
    r.schemaVersion === 3 &&
    (r.authentication === "none" || r.authentication === "bearer") &&
    typeof r.origin === "string" &&
    r.origin.length <= 4096 &&
    typeof r.httpStatus === "number" &&
    r.httpStatus >= 100 &&
    r.httpStatus <= 599 &&
    typeof r.redirectStopped === "boolean" &&
    typeof r.redirectsFollowed === "number" &&
    r.redirectsFollowed >= 0 &&
    r.redirectsFollowed <= 5 &&
    typeof r.headerCount === "number" &&
    r.headerCount >= 0 &&
    r.headerCount <= 128 &&
    typeof r.elapsedMs === "number" &&
    Number.isFinite(r.elapsedMs) &&
    r.elapsedMs >= 0 &&
    Array.isArray(r.findings) &&
    r.findings.length === 8 &&
    r.findings.every((f: unknown) => {
      if (typeof f !== "object" || f === null) return false;
      const a = f as Record<string, unknown>;
      return (
        typeof a.id === "string" &&
        typeof a.status === "string" &&
        (statuses as readonly string[]).includes(a.status) &&
        typeof a.titleKey === "string" &&
        a.titleKey in en &&
        typeof a.detailKey === "string" &&
        a.detailKey in en &&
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
