import en from "../../../resources/en.json" with { type: "json" };
import {
  isFinding,
  isReport,
  isReportComparison,
  type Finding,
  type Report,
  type ReportComparison,
} from "./model.ts";

/** Mirrors MAX_SCAN_ADDRESSES in Rust. */
export const maxScanAddresses = 20;
/** Mirrors MAX_TARGET_BYTES in Rust. */
const maxAddressBytes = 4096;

type InitialProbe = "confirmed" | "unconfirmed" | "timedOut";

/** Why an address has no report. */
export interface EntryFailure {
  key: string;
  initialOriginProbe?: InitialProbe;
}

/** One listed address: its report, or why it has none. */
export type ScanEntry =
  | { address: string; report: Report; failure?: undefined }
  | { address: string; failure: EntryFailure; report?: undefined };

/** Several addresses checked one after another with the same settings. */
export interface ScanRun {
  schemaVersion: 3;
  authentication: Report["authentication"];
  entries: ScanEntry[];
}

/** What an address of the running scan is waiting for, as scan.rs Step writes it. */
export type ScanStep =
  | { kind: "page" }
  | { kind: "http3" }
  | { kind: "host" }
  | { kind: "cors" }
  /** Files that should not be public at a site or one of its folders: requests sent and the most it sends. */
  | { kind: "exposedFiles"; place: string; sent: number; total: number }
  | { kind: "listings"; sent: number; total: number }
  | { kind: "sourceMaps"; sent: number; total: number };

/** The address the running scan is checking, and what it is waiting for. */
export interface ScanProgress {
  position: number;
  total: number;
  address: string;
  step: ScanStep;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/** The address as the program saves it: canonical, without credentials, query or fragment. */
function parseAddress(value: unknown): URL | null {
  if (typeof value !== "string" || new TextEncoder().encode(value).length > maxAddressBytes)
    return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  const valid =
    (url.protocol === "http:" || url.protocol === "https:") &&
    url.username === "" &&
    url.password === "" &&
    !value.includes("?") &&
    !value.includes("#") &&
    url.href === value;
  return valid ? url : null;
}

/** A report ends at the address's origin, or at HTTPS after a same-host upgrade without a token. */
function reachable(address: URL, report: Report): boolean {
  if (address.origin === report.origin) return true;
  const upgraded = new URL(report.origin);
  return (
    report.authentication === "none" &&
    address.protocol === "http:" &&
    address.port === "" &&
    upgraded.protocol === "https:" &&
    upgraded.port === "" &&
    upgraded.hostname === address.hostname
  );
}

function isEntryFailure(value: unknown, address: URL): value is EntryFailure {
  if (!isRecord(value) || typeof value.key !== "string") return false;
  const probe = value.initialOriginProbe;
  return (
    value.key.startsWith("error.") &&
    Object.hasOwn(en, value.key) &&
    (probe === undefined ||
      (address.protocol === "https:" &&
        (probe === "confirmed" || probe === "unconfirmed" || probe === "timedOut")))
  );
}

/** The same rules as the Rust reader, so a scan the window shows is one the CLI opens. */
export function isScanRun(value: unknown): value is ScanRun {
  if (!isRecord(value) || value.schemaVersion !== 3) return false;
  const authentication = value.authentication;
  if (authentication !== "none" && authentication !== "bearer") return false;
  const entries = value.entries;
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > maxScanAddresses)
    return false;
  const seen = new Set<string>();
  let tokenOrigin: string | null = null;
  for (const entry of entries) {
    if (!isRecord(entry)) return false;
    const address = parseAddress(entry.address);
    if (address === null || seen.has(address.href)) return false;
    seen.add(address.href);
    if (authentication === "bearer") {
      tokenOrigin ??= address.origin;
      if (address.protocol !== "https:" || address.origin !== tokenOrigin) return false;
    }
    const hasReport = entry.report !== undefined;
    if (hasReport === (entry.failure !== undefined)) return false;
    if (hasReport) {
      const report = entry.report;
      if (
        !isReport(report) ||
        report.authentication !== authentication ||
        !reachable(address, report)
      )
        return false;
    } else if (!isEntryFailure(entry.failure, address)) return false;
  }
  return true;
}

export function scanFailures(scan: ScanRun): number {
  return scan.entries.filter((entry) => entry.failure !== undefined).length;
}

/** The origin of the final response when it is not the address's own. */
export function finalOrigin(entry: ScanEntry): string | undefined {
  if (!entry.report) return undefined;
  return new URL(entry.address).origin === entry.report.origin ? undefined : entry.report.origin;
}

/** One side of a compared address. */
export interface EntrySide {
  address: string;
  failure?: string;
}

export interface EntryComparison {
  first?: EntrySide;
  second?: EntrySide;
  reports?: ReportComparison;
  /** Warnings of a second report with no first report to compare with. All are new. */
  unmatchedWarnings: Finding[];
  newWarnings: number;
}

export interface ScanComparison {
  entries: EntryComparison[];
  newWarnings: number;
  repeatedWarnings: number;
}

function isEntrySide(value: unknown): value is EntrySide {
  return (
    isRecord(value) &&
    parseAddress(value.address) !== null &&
    (value.failure === undefined ||
      (typeof value.failure === "string" &&
        value.failure.startsWith("error.") &&
        Object.hasOwn(en, value.failure)))
  );
}

function isEntryComparison(value: unknown): value is EntryComparison {
  if (!isRecord(value)) return false;
  const { first, second, reports, unmatchedWarnings, newWarnings } = value;
  if (first === undefined && second === undefined) return false;
  if (first !== undefined && !isEntrySide(first)) return false;
  if (second !== undefined && !isEntrySide(second)) return false;
  if (!Array.isArray(unmatchedWarnings) || !unmatchedWarnings.every(isFinding)) return false;
  const warnings: Finding[] = unmatchedWarnings;
  if (!warnings.every((finding) => finding.status === "warning")) return false;
  const both = isEntrySide(first) && isEntrySide(second);
  const compared = both && first.failure === undefined && second.failure === undefined;
  if (reports === undefined ? compared : !compared || !isReportComparison(reports)) return false;
  const fresh = (isReportComparison(reports) ? reports.newWarnings : 0) + warnings.length;
  return newWarnings === fresh;
}

export function isScanComparison(value: unknown): value is ScanComparison {
  if (!isRecord(value) || !Array.isArray(value.entries) || !value.entries.every(isEntryComparison))
    return false;
  const entries: EntryComparison[] = value.entries;
  const fresh = entries.reduce((sum, entry) => sum + entry.newWarnings, 0);
  const repeated = entries.reduce((sum, entry) => sum + (entry.reports?.repeatedWarnings ?? 0), 0);
  return (
    entries.length > 0 &&
    entries.length <= 2 * maxScanAddresses &&
    value.newWarnings === fresh &&
    value.repeatedWarnings === repeated
  );
}

/** The address an entry of a comparison is about. */
export function comparedAddress(entry: EntryComparison): string {
  return (entry.second ?? entry.first)?.address ?? "";
}
