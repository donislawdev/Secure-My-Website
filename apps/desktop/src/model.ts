import en from "../../../resources/en.json" with { type: "json" };
import { isObservedSettings, type ObservedSettings } from "./observedSettings.ts";
export const statuses = ["pass", "warning", "review", "info", "notApplicable"] as const;
export type FindingStatus = (typeof statuses)[number];
export type StatusFilter = "all" | FindingStatus;
/** Every check of an audit, in the order the audit reports them. Mirrors CHECK_IDS in Rust. */
export const checkIds = [
  "https",
  "hsts",
  "csp",
  "nosniff",
  "referrer",
  "framing",
  "permissions",
  "cors",
  "isolation",
  "legacy",
  "cookies",
  "disclosure",
  "cache",
] as const;
const findingIds: readonly string[] = checkIds;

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
  /** Absent for a protocol version the engine does not name. */
  httpVersion?: "HTTP/0.9" | "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/3";
  authentication: "none" | "bearer";
  origin: string;
  httpStatus: number;
  redirectsFollowed: number;
  redirectStopped: boolean;
}
export interface Report extends ResponseContext {
  settings: ObservedSettings;
  schemaVersion: 3;
  http3Probe: "notTested" | "confirmed" | "unconfirmed" | "timedOut" | "requiresHttps";
  headerCount: number;
  elapsedMs: number;
  findings: Finding[];
}

export function probeResultKey(value: Report["http3Probe"]): string {
  return value === "timedOut" ? "protocol.timeout" : `protocol.${value}`;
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
    (r.httpVersion === undefined ||
      ["HTTP/0.9", "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/3"].some((v) => v === r.httpVersion)) &&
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
    isObservedSettings(r.settings) &&
    (r.http3Probe === "notTested" ||
      (r.http3Probe === "requiresHttps"
        ? r.origin.startsWith("http:")
        : r.origin.startsWith("https:") &&
          ["confirmed", "unconfirmed", "timedOut"].some((v) => v === r.http3Probe))) &&
    typeof r.headerCount === "number" &&
    Number.isInteger(r.headerCount) &&
    r.headerCount >= 0 &&
    r.headerCount <= 128 &&
    typeof r.elapsedMs === "number" &&
    Number.isSafeInteger(r.elapsedMs) &&
    r.elapsedMs >= 0 &&
    Array.isArray(r.findings) &&
    r.findings.length === checkIds.length &&
    r.findings.every(isFinding) &&
    new Set(r.findings.map((f) => f.id)).size === checkIds.length
  );
}

export interface FindingChange {
  first: Finding;
  second: Finding;
  /** Decided by the engine: the second report warns where the first had no such warning. */
  newWarning: boolean;
}

export interface ReportComparison {
  first: ResponseContext;
  second: ResponseContext;
  contextDiffers: boolean;
  compared: number;
  changes: FindingChange[];
  newWarnings: number;
  repeatedWarnings: number;
}

function isFindingChange(c: unknown): c is FindingChange {
  return (
    isRecord(c) &&
    isFinding(c.first) &&
    isFinding(c.second) &&
    c.first.id === c.second.id &&
    typeof c.newWarning === "boolean" &&
    (!c.newWarning || c.second.status === "warning")
  );
}

export function isReportComparison(r: unknown): r is ReportComparison {
  if (!isRecord(r) || !Array.isArray(r.changes) || !r.changes.every(isFindingChange)) return false;
  const changes: FindingChange[] = r.changes;
  const fresh = changes.filter((c) => c.newWarning).length;
  return (
    isResponseContext(r.first) &&
    isResponseContext(r.second) &&
    typeof r.contextDiffers === "boolean" &&
    r.compared === findingIds.length &&
    changes.length <= findingIds.length &&
    new Set(changes.map((c) => c.first.id)).size === changes.length &&
    r.newWarnings === fresh &&
    typeof r.repeatedWarnings === "number" &&
    Number.isInteger(r.repeatedWarnings) &&
    r.repeatedWarnings >= 0 &&
    r.repeatedWarnings + fresh <= findingIds.length
  );
}

export function authenticationContextKey(report: Report): string {
  if (report.authentication === "none") return "auth.anonymousContext";
  if (report.httpStatus === 401) return "auth.unauthorized";
  if (report.httpStatus === 403) return "auth.forbidden";
  return "auth.bearerContext";
}
