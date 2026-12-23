import type { Finding } from "./model.ts";
import { fill, type Translate } from "./i18n.ts";
import { factRow, type FactRow } from "./factRow.ts";
import { resultOf } from "./checks.ts";
import { isRecord, isSavedAddress } from "./savedValues.ts";
import { isPermissionPolicies, type PermissionPolicies } from "./permissionSettings.ts";
import { cspCounts, cspRows, isCspInventory, type CspInventory } from "./cspSettings.ts";
import en from "../../../resources/en.json" with { type: "json" };
import { isCorsExposure, corsExposureRows, type CorsExposure } from "./corsExposure.ts";
import { isCorsRequestLists, corsRequestRows, type CorsRequestLists } from "./corsRequests.ts";
import { isCorsMaxAge, corsMaxAgeRows, type CorsMaxAge } from "./corsMaxAge.ts";
import { isCorsProbe, corsProbeRows, type CorsProbe } from "./corsProbe.ts";
import { isExposedFiles, type ExposedFiles } from "./exposedFiles/answers.ts";
import { exposedFileRows } from "./exposedFiles/rows.ts";
import { isWebOrigin } from "./webOrigin.ts";
import { isDecimalSeconds } from "./decimalSeconds.ts";
import { isDeclaredContentType, contentTypeText, type DeclaredContentType } from "./contentType.ts";
import { cookieRows, isCookieInventory, type CookieInventory } from "./cookies.ts";
import { disclosureRows, isDisclosureInventory, type DisclosureInventory } from "./disclosure.ts";
import { caaRows, isCaa, type Caa } from "./caa.ts";
import { dnssecRows, isDnssec, type Dnssec } from "./dnssec.ts";
import { ipv6Rows, isIpv6, type Ipv6 } from "./ipv6.ts";
import { dmarcRows, isMail, spfRows, type Mail } from "./mail.ts";
import { isMtaSts, mtaStsRows, type MtaSts } from "./mtaSts.ts";
import { isPreloadList, preloadListRows, type PreloadList } from "./preloadList.ts";
import { cacheRows, isCachePolicy, type CachePolicy } from "./cache.ts";
import { isLegacyHeaders, legacyRows, type LegacyHeaders } from "./legacy.ts";
import { certificateRows, isCertificate, type Certificate } from "./certificate.ts";
import { isOldTls, oldTlsRows, type OldTls } from "./oldTls.ts";
import { httpEntryRows, isHttpEntry, type HttpEntry } from "./httpEntry.ts";
import { isPageContent, pageRows, type PageContent } from "./pageContent.ts";
import { isReporting, reportingRows, type Reporting } from "./reporting.ts";
import {
  integrityPolicyRows,
  isIntegrityPolicies,
  type IntegrityPolicies,
} from "./integrityPolicy.ts";
import { isSecurityTxt, securityTxtRows, type SecurityTxt } from "./securityTxt.ts";
import {
  isIsolationPolicies,
  isolationRows,
  sendsIsolationHeaders,
  type IsolationPolicies,
} from "./isolation.ts";

interface HstsSettings {
  maxAgeSeconds: string | null;
  includeSubdomains: boolean;
}

export interface ObservedSettings {
  permissionPolicies?: PermissionPolicies;
  csp?: CspInventory;
  certificate?: Certificate | null;
  /** Where the redirect leads that the audit stopped at. */
  redirectTo?: string | null;
  /** Recorded for an https address in a scan. */
  oldTls?: OldTls | null;
  /** Recorded for an https address in a scan. */
  httpEntry?: HttpEntry | null;
  /** Recorded when the HTML of the final page was read. */
  page?: PageContent | null;
  /** Recorded when the page asks browsers to send reports. */
  reporting?: Reporting | null;
  /** Recorded when the page sends Integrity-Policy or its Report-Only version. */
  integrityPolicy?: IntegrityPolicies | null;
  /** Recorded for an https address in a scan. */
  securityTxt?: SecurityTxt | null;
  /** Recorded for an https address in a scan. */
  caa?: Caa | null;
  /** Recorded for every address in a scan. */
  dnssec?: Dnssec | null;
  /** Recorded for every address in a scan. */
  ipv6?: Ipv6 | null;
  /** Recorded for every address in a scan. */
  mail?: Mail | null;
  /** Recorded for every address in a scan. */
  mtaSts?: MtaSts | null;
  /** Recorded only when the scan was asked to ask about the list. */
  preloadList?: PreloadList | null;
  corsOrigin?: string | null;
  corsExposure?: CorsExposure | null;
  corsRequests?: CorsRequestLists | null;
  corsMaxAge?: CorsMaxAge | null;
  /** Recorded for an https address in a scan. */
  corsProbe?: CorsProbe | null;
  /** Recorded when the scan was asked to look for exposed files. */
  exposedFiles?: ExposedFiles | null;
  contentType?: DeclaredContentType | null;
  facts: { labelKey: string; valueKey: string }[];
  hsts: HstsSettings | null;
  nosniff: "observed.absent" | "observed.repeated" | "observed.nosniffInvalid" | null;
  framing: "observed.xfoDeny" | "observed.xfoSameOrigin" | null;
  cookies?: CookieInventory;
  disclosure?: DisclosureInventory;
  /** Every audit records it. */
  cache?: CachePolicy | null;
  /** Absent when the final response sent no outdated security header. */
  legacy?: LegacyHeaders | null;
  /** Every audit that assesses response headers records it. */
  isolation?: IsolationPolicies | null;
}

function nosniffState({ nosniff }: ObservedSettings) {
  if (nosniff === null) return "state.unknown";
  return nosniff === "observed.absent" ? "state.absent" : "state.invalid";
}

function framingState({ facts }: ObservedSettings) {
  const xfo = facts.find((fact) => fact.labelKey === "fact.framing.xfo");
  if (xfo?.valueKey === "value.undeclared") return "state.absent";
  if (xfo?.valueKey === "value.unsupportedXfo") return "state.invalid";
  return "state.unknown";
}

function isolationState({ isolation }: ObservedSettings) {
  if (!isolation) return "state.unknown";
  return sendsIsolationHeaders(isolation) ? "state.present" : "state.absent";
}

/** Whether the response sent Cache-Control at all. */
function cacheState({ cache }: ObservedSettings) {
  if (!cache) return "state.unknown";
  return cache.directives.length > 0 || cache.otherDirectives > 0
    ? "state.present"
    : "state.absent";
}

/** The state of a setting that the result alone does not tell, by the id of the check. */
const statesFromSettings = new Map<string, (settings: ObservedSettings) => string>([
  ["nosniff", nosniffState],
  ["framing", framingState],
  ["cache", cacheState],
  ["isolation", isolationState],
]);

export function settingState(finding: Finding, settings: ObservedSettings): string {
  const result = resultOf(finding.detailKey);
  if (!result) return "state.unknown";
  if (result.state !== "fromSettings") return `state.${result.state}`;
  return statesFromSettings.get(result.check ?? "")?.(settings) ?? "state.unknown";
}

function isHsts(value: unknown): value is HstsSettings {
  if (typeof value !== "object" || value === null) return false;
  const h = value as Record<string, unknown>;
  const age = h.maxAgeSeconds;
  return typeof h.includeSubdomains === "boolean" && (age === null || isDecimalSeconds(age));
}

/** Permissions and CORS request lists have structured fields, never facts. */
function isStructuredLabel(label: string) {
  return (
    label.startsWith("fact.permissions.") ||
    label === "fact.cors.methods" ||
    label === "fact.cors.headers"
  );
}

const isCorsOrigin = (value: unknown) =>
  typeof value === "string" && value.length <= 4096 && isWebOrigin(value);

const isTextKey = (value: unknown, prefix: string): value is string =>
  typeof value === "string" && value.startsWith(prefix) && Object.hasOwn(en, value);

const isFact = (value: unknown) =>
  isRecord(value) &&
  isTextKey(value.labelKey, "fact.") &&
  !isStructuredLabel(value.labelKey) &&
  isTextKey(value.valueKey, "value.");

type Checks = Partial<Record<keyof ObservedSettings, (value: unknown) => boolean>>;

/** Settings a report may leave out. */
const optional: Checks = {
  permissionPolicies: isPermissionPolicies,
  csp: isCspInventory,
  cookies: isCookieInventory,
  disclosure: isDisclosureInventory,
};

/** Settings a report may leave out or save as null. */
const nullable: Checks = {
  corsExposure: isCorsExposure,
  corsRequests: isCorsRequestLists,
  corsMaxAge: isCorsMaxAge,
  corsProbe: isCorsProbe,
  corsOrigin: isCorsOrigin,
  exposedFiles: isExposedFiles,
  contentType: isDeclaredContentType,
  cache: isCachePolicy,
  legacy: isLegacyHeaders,
  isolation: isIsolationPolicies,
  certificate: isCertificate,
  redirectTo: isSavedAddress,
  oldTls: isOldTls,
  httpEntry: isHttpEntry,
  page: isPageContent,
  reporting: isReporting,
  integrityPolicy: isIntegrityPolicies,
  securityTxt: isSecurityTxt,
  caa: isCaa,
  dnssec: isDnssec,
  ipv6: isIpv6,
  mail: isMail,
  mtaSts: isMtaSts,
  preloadList: isPreloadList,
};

/** Settings every report has, null when there is nothing to say. */
const required: Checks = {
  hsts: isHsts,
  nosniff: (value) =>
    value === "observed.absent" ||
    value === "observed.repeated" ||
    value === "observed.nosniffInvalid",
  framing: (value) => value === "observed.xfoDeny" || value === "observed.xfoSameOrigin",
};

export function isObservedSettings(value: unknown): value is ObservedSettings {
  if (!isRecord(value)) return false;
  const every = (checks: Checks, isEmpty: (setting: unknown) => boolean) =>
    Object.entries(checks).every(([name, check]) => isEmpty(value[name]) || check(value[name]));
  return (
    Array.isArray(value.facts) &&
    value.facts.length <= 200 &&
    value.facts.every(isFact) &&
    every(optional, (setting) => setting === undefined) &&
    every(nullable, (setting) => setting == null) &&
    every(required, (setting) => setting === null)
  );
}

type RowsOf = (settings: ObservedSettings, t: Translate) => FactRow[];

/** The rows of a setting, or nothing when the report does not have it. */
const rowsOf = <T>(
  setting: T | null | undefined,
  rows: (setting: T, t: Translate) => FactRow[],
  t: Translate,
) => (setting ? rows(setting, t) : []);

/** What a check found beyond its facts, by the id of the check. */
const findings = new Map<string, RowsOf>([
  [
    "cors",
    (s, t) => rowsOf(s.corsOrigin, (origin) => [factRow("finding.corsOrigin", origin, t)], t),
  ],
  [
    "https",
    (s, t) => [...rowsOf(s.certificate, certificateRows, t), ...rowsOf(s.oldTls, oldTlsRows, t)],
  ],
  ["integrity", (s, t) => rowsOf(s.integrityPolicy, integrityPolicyRows, t)],
  ["redirect", (s, t) => rowsOf(s.httpEntry, httpEntryRows, t)],
  ["reporting", (s, t) => rowsOf(s.reporting, reportingRows, t)],
  ["securitytxt", (s, t) => rowsOf(s.securityTxt, securityTxtRows, t)],
  ["caa", (s, t) => rowsOf(s.caa, caaRows, t)],
  ["dnssec", (s, t) => rowsOf(s.dnssec, dnssecRows, t)],
  ["ipv6", (s, t) => rowsOf(s.ipv6, ipv6Rows, t)],
  ["spf", (s, t) => rowsOf(s.mail, spfRows, t)],
  ["dmarc", (s, t) => rowsOf(s.mail, dmarcRows, t)],
  ["mtasts", (s, t) => rowsOf(s.mtaSts, mtaStsRows, t)],
  ["preloadlist", (s, t) => rowsOf(s.preloadList, preloadListRows, t)],
]);

/** The lists a check saves, by the id of the check. */
const inventories = new Map<string, RowsOf>([
  ["cache", (s, t) => rowsOf(s.cache, cacheRows, t)],
  ["cookies", (s, t) => rowsOf(s.cookies, cookieRows, t)],
  [
    "cors",
    (s, t) => [
      ...rowsOf(s.corsRequests, corsRequestRows, t),
      ...rowsOf(s.corsExposure, corsExposureRows, t),
      ...rowsOf(s.corsMaxAge, corsMaxAgeRows, t),
      ...rowsOf(s.corsProbe, corsProbeRows, t),
    ],
  ],
  ["csp", (s, t) => rowsOf(s.csp, cspRows, t)],
  ["disclosure", (s, t) => rowsOf(s.disclosure, disclosureRows, t)],
  ["exposedfiles", (s, t) => rowsOf(s.exposedFiles, exposedFileRows, t)],
  ["isolation", (s, t) => rowsOf(s.isolation, isolationRows, t)],
  ["legacy", (s, t) => rowsOf(s.legacy, legacyRows, t)],
]);

/** The facts of a check, several values of one fact in one row. */
function factRows(id: string, facts: ObservedSettings["facts"], t: Translate): FactRow[] {
  const values = new Map<string, string[]>();
  for (const { labelKey, valueKey } of facts) {
    if (labelKey.startsWith(`fact.${id}.`))
      values.set(labelKey, [...(values.get(labelKey) ?? []), t(valueKey)]);
  }
  return Array.from(values, ([key, texts]) => factRow(key, texts.join(", "), t));
}

export function settingFactRows(id: string, settings: ObservedSettings, t: Translate): FactRow[] {
  const type = id === "nosniff" ? settings.contentType : null;
  return [
    ...(type ? [factRow("contentType.label", contentTypeText(type, t), t)] : []),
    ...factRows(id, settings.facts, t),
    ...rowsOf(settings.page, (page) => pageRows(id, page, t), t),
    ...(findings.get(id)?.(settings, t) ?? []),
  ];
}

export function settingRows(id: string, settings: ObservedSettings, t: Translate): FactRow[] {
  return [...settingFactRows(id, settings, t), ...(inventories.get(id)?.(settings, t) ?? [])];
}

const observedKey = (finding: Finding) => finding.detailKey.replace(/^detail\./, "observed.");

function cspSummary(finding: Finding, csp: CspInventory, t: Translate) {
  const counts = cspCounts(csp, t);
  return typeof csp.enforced === "object" && csp.enforced.policies.length === 1
    ? fill(t("csp.singleSummary"), { counts, setting: t(observedKey(finding)) })
    : counts;
}

const transportDetails = new Set([
  "detail.https",
  "detail.httpsAfterHttp",
  "detail.certificateRenewalDue",
  "detail.certificateEndsSoon",
  "detail.certificateChain",
  "detail.httpsOldTls",
]);
const tlsVersions = new Set(["value.tls10", "value.tls11", "value.tls12", "value.tls13"]);

/** The transport with its TLS version, when both are known. */
function transportSummary(finding: Finding, { facts }: ObservedSettings, t: Translate) {
  if (!transportDetails.has(finding.detailKey)) return undefined;
  const version = facts.find((fact) => fact.labelKey === "fact.https.tls")?.valueKey;
  if (!version || !tlsVersions.has(version)) return undefined;
  return fill(t("observed.transportWithTls"), {
    transport: t(observedKey(finding)),
    version: t(version),
  });
}

const hstsSummary = ({ maxAgeSeconds, includeSubdomains }: HstsSettings, t: Translate) =>
  fill(t("observed.hstsSettings"), {
    seconds: maxAgeSeconds ?? t("observed.ageOverflow"),
    subdomains: t(includeSubdomains ? "observed.included" : "observed.omitted"),
  });

function nosniffSummary(finding: Finding, settings: ObservedSettings, t: Translate) {
  const setting = t(settings.nosniff ?? observedKey(finding));
  const type = settings.contentType;
  return type && typeof type === "object"
    ? fill(t("contentType.summary"), { setting, type: type.mediaType })
    : setting;
}

export function observedSetting(finding: Finding, settings: ObservedSettings, t: Translate) {
  if (finding.id === "csp" && settings.csp) return cspSummary(finding, settings.csp, t);
  const transport = transportSummary(finding, settings, t);
  if (transport !== undefined) return transport;
  if (finding.id === "hsts" && settings.hsts) return hstsSummary(settings.hsts, t);
  if (finding.id === "nosniff") return nosniffSummary(finding, settings, t);
  if (finding.id === "framing" && settings.framing) return t(settings.framing);
  return t(observedKey(finding));
}
