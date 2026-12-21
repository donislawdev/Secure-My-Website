import type { Finding } from "./model.ts";
import { fill } from "./i18n.ts";
import { isPermissionPolicies, type PermissionPolicies } from "./permissionSettings.ts";
import { cspCounts, cspRows, isCspInventory, type CspInventory } from "./cspSettings.ts";
import en from "../../../resources/en.json" with { type: "json" };
import { isCorsExposure, corsExposureRows, type CorsExposure } from "./corsExposure.ts";
import { isCorsRequestLists, corsRequestRows, type CorsRequestLists } from "./corsRequests.ts";
import { isCorsMaxAge, corsMaxAgeRows, type CorsMaxAge } from "./corsMaxAge.ts";
import { isCorsProbe, corsProbeRows, type CorsProbe } from "./corsProbe.ts";
import { exposedFileRows, isExposedFiles, type ExposedFiles } from "./exposedFiles.ts";
import { isWebOrigin } from "./webOrigin.ts";
import { isDecimalSeconds } from "./decimalSeconds.ts";
import { isDeclaredContentType, contentTypeText, type DeclaredContentType } from "./contentType.ts";
import { cookieRows, isCookieInventory, type CookieInventory } from "./cookies.ts";
import { disclosureRows, isDisclosureInventory, type DisclosureInventory } from "./disclosure.ts";
import { cacheRows, isCachePolicy, type CachePolicy } from "./cache.ts";
import { isLegacyHeaders, legacyRows, type LegacyHeaders } from "./legacy.ts";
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

/** What http://<host>/ answered: each response, then how the check ended. */
export interface HttpEntry {
  steps: { address: string; status: number }[];
  end:
    { kind: "page" } | { kind: "otherAddress"; location: string } | { kind: "failed"; key: string };
}

const resourceKinds = ["script", "style", "frame", "object", "image", "media", "form"] as const;

/** A resource of the page, its address without query string. */
export interface PageResource {
  kind: (typeof resourceKinds)[number];
  address: string;
}

/** How much of the HTML of the page was checked, and what it loads. */
export interface PageContent {
  bytes: number;
  end: "complete" | "limit" | "interrupted" | "unreadable";
  metaPolicies: number;
  /** The policy of `<meta name="referrer">`, which replaces the header. */
  referrerMeta?: string;
  /** http:// addresses, for an https page. */
  insecure?: {
    forms: number;
    formsOtherHost: number;
    active: number;
    passive: number;
    examples: PageResource[];
  };
  /** Scripts and stylesheets from other origins. */
  external?: {
    total: number;
    unchecked: number;
    blocked: number;
    uncheckedExamples: PageResource[];
    blockedExamples: PageResource[];
  };
  /** How the CSP treats the scripts and stylesheets of the page. */
  cspLoad?: {
    found: number;
    blocked: number;
    inlineBlocked: number;
    reportOnly: number;
    uncertain: number;
    more: boolean;
    blockedExamples: PageResource[];
    reportOnlyExamples: PageResource[];
    scriptOrigins: string[];
    scriptOriginCount: number;
    styleOrigins: string[];
    styleOriginCount: number;
  };
}

export interface ObservedSettings {
  permissionPolicies?: PermissionPolicies;
  csp?: CspInventory;
  certificate?: {
    issuedUtc: string;
    expiresUtc: string;
    sanNames: string[];
    issuerCommonName: string | null;
    sanCounts: { dns: number; ip: number } | null;
  } | null;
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

export function settingState(finding: Finding, settings: ObservedSettings): string {
  switch (finding.detailKey) {
    case "detail.https":
    case "detail.cleartext":
    case "detail.httpsAfterHttp":
    case "detail.certificateRenewalDue":
    case "detail.certificateEndsSoon":
    case "detail.redirect":
    case "detail.redirectNoHttp":
    case "detail.redirectNoAnswer":
    case "detail.redirectMissing":
    case "detail.redirectLate":
    case "detail.redirectOtherHost":
    case "detail.redirectBroken":
    case "detail.mixedForm":
    case "detail.mixedActive":
    case "detail.mixedPassive":
    case "detail.mixedUpgraded":
    case "detail.mixedNone":
    case "detail.pagePartial":
    case "detail.integrityBlocked":
    case "detail.integrityMissing":
    case "detail.integrity":
    case "detail.integrityNone":
    case "detail.cspLoadBlocked":
    case "detail.cspLoadReportOnly":
    case "detail.cspLoadUncertain":
    case "detail.cspLoadUnassessed":
    case "detail.cspLoadNone":
      return "state.observed";
    case "detail.cspLoadNoPolicy":
    case "detail.reportingNone":
    case "detail.securityTxtMissing":
      return "state.absent";
    case "detail.integrityPolicyBlocks":
    case "detail.integrityPolicyReportOnly":
    case "detail.reportingUndefined":
    case "detail.reportingInsecure":
    case "detail.reportingUnreadable":
    case "detail.reportingUriInsecure":
    case "detail.reportingLegacy":
    case "detail.reportingUriOnly":
    case "detail.reporting":
    case "detail.securityTxtNoContact":
    case "detail.securityTxtNoExpires":
    case "detail.securityTxtExpired":
    case "detail.securityTxtNotText":
    case "detail.securityTxtTooLarge":
    case "detail.securityTxtOtherHost":
    case "detail.securityTxtCanonical":
    case "detail.securityTxtContactInsecure":
    case "detail.securityTxtLongExpiry":
    case "detail.securityTxt":
      return "state.observed";
    case "detail.securityTxtNoAnswer":
    case "detail.securityTxtNotChecked":
    case "detail.securityTxtEnteredHttp":
      return "state.skipped";
    case "detail.exposedFilesSecrets":
    case "detail.exposedFilesData":
    case "detail.exposedFilesRepository":
    case "detail.exposedFilesLog":
    case "detail.exposedFilesDebug":
    case "detail.exposedFilesServerVersion":
    case "detail.exposedFilesServerInfo":
    case "detail.exposedFilesListing":
    case "detail.exposedFilesSourceMap":
    case "detail.exposedFilesApiDocs":
    case "detail.exposedFilesFolderIndex":
    case "detail.exposedFilesOwn":
      return "state.present";
    case "detail.exposedFiles":
    case "detail.exposedFilesWithOwn":
      return "state.absent";
    case "detail.exposedFilesIncomplete":
      return "state.unknown";
    case "detail.exposedFilesOff":
      return "state.off";
    case "detail.mixedHttpPage":
    case "detail.pageNotRead":
      return "state.skipped";
    case "detail.redirectNotChecked":
    case "detail.redirectEnteredHttp":
      return "state.skipped";
    case "detail.cspMissing":
    case "detail.referrerMissing":
    case "detail.permissionsMissing":
    case "detail.corsMissing":
    case "detail.hstsMissing":
    case "detail.cookiesNone":
    case "detail.disclosureNone":
    case "detail.legacyNone":
      return "state.absent";
    case "detail.nosniffMissing":
      if (settings.nosniff === "observed.absent") return "state.absent";
      if (
        settings.nosniff === "observed.nosniffInvalid" ||
        settings.nosniff === "observed.repeated"
      )
        return "state.invalid";
      return "state.unknown";
    case "detail.hstsInvalid":
    case "detail.corsCredentialsInvalid":
    case "detail.isolationIgnored":
      return "state.invalid";
    case "detail.isolationIsolated":
    case "detail.isolationOpener":
    case "detail.isolationOpenerDefault":
    case "detail.isolationResource":
    case "detail.isolationResourceOpen":
      if (!settings.isolation) return "state.unknown";
      return sendsIsolationHeaders(settings.isolation) ? "state.present" : "state.absent";
    case "detail.hstsDisabled":
      return "state.off";
    case "detail.hstsHttp":
    case "detail.hstsIp":
    case "detail.noDocument":
    case "detail.isolationNoDocument":
    case "detail.documentOnly":
    case "detail.redirectStopped":
      return "state.skipped";
    case "detail.contentTypeUncertain":
    case "detail.isolationTypeUncertain":
    case "detail.hstsUncertain":
    case "detail.framingCspUncertain":
    case "detail.framingCspLimited":
    case "detail.notModified":
      return "state.unknown";
    case "detail.framingMissing": {
      const xfo = settings.facts.find((fact) => fact.labelKey === "fact.framing.xfo");
      if (xfo?.valueKey === "value.undeclared") return "state.absent";
      if (xfo?.valueKey === "value.unsupportedXfo") return "state.invalid";
      return "state.unknown";
    }
    case "detail.hsts":
    case "detail.hstsShort":
    case "detail.hstsPreloadRequirements":
    case "detail.hstsPreloadReady":
    case "detail.hstsPreloadHeader":
    case "detail.hstsPreloadRedirect":
    case "detail.hstsPreloadFirstResponse":
    case "detail.hstsLimited":
    case "detail.cspEmpty":
    case "detail.cspNoScriptPolicy":
    case "detail.cspScriptPartial":
    case "detail.cspScriptSources":
    case "detail.cspBroadSources":
    case "detail.cspInline":
    case "detail.cspEval":
    case "detail.cspInlineEval":
    case "detail.cspMultiple":
    case "detail.cspUncertain":
    case "detail.cspLimited":
    case "detail.cspReportOnly":
    case "detail.nosniff":
    case "detail.nosniffTypeUncertain":
    case "detail.referrerNoReferrer":
    case "detail.referrerSameOrigin":
    case "detail.referrerStrictOrigin":
    case "detail.referrerStrictOriginCrossOrigin":
    case "detail.referrerOrigin":
    case "detail.referrerOriginCrossOrigin":
    case "detail.referrerUnsafeUrl":
    case "detail.referrerWhenDowngrade":
    case "detail.referrerRepeated":
    case "detail.referrerUnrecognized":
    case "detail.referrerUnsupported":
    case "detail.referrerLimited":
    case "detail.framing":
    case "detail.permissionsFeatures":
    case "detail.permissionsAnyOrigin":
    case "detail.permissionsPartial":
    case "detail.permissionsOther":
    case "detail.permissionsLimited":
    case "detail.permissionsUnassessed":
    case "detail.permissionsReportOnly":
    case "detail.permissionsReportIssue":
    case "detail.corsWildcardCredentials":
    case "detail.corsWildcard":
    case "detail.corsNull":
    case "detail.corsNullCredentials":
    case "detail.corsExplicit":
    case "detail.corsExplicitCredentials":
    case "detail.corsUncertain":
    case "detail.corsOriginUnassessed":
    case "detail.corsCredentialsWithoutOrigin":
    case "detail.corsProbeAny":
    case "detail.corsProbeAnyCredentials":
    case "detail.corsProbePrefix":
    case "detail.corsProbePrefixCredentials":
    case "detail.corsProbeHttp":
    case "detail.corsProbeHttpCredentials":
    case "detail.framingCspDeny":
    case "detail.framingCspSelf":
    case "detail.framingCspSources":
    case "detail.framingCspAny":
    case "detail.cookies":
    case "detail.cookiesRejected":
    case "detail.cookiesUnencrypted":
    case "detail.cookiesReview":
    case "detail.cookiesRemoval":
    case "detail.disclosureVersion":
    case "detail.disclosureSoftware":
    case "detail.legacyXss":
    case "detail.legacyXssOff":
    case "detail.legacyUnused":
      return "state.present";
    case "detail.cacheShared":
    case "detail.cacheSharedCopy":
    case "detail.cacheBrowser":
    case "detail.cacheNoStore":
    case "detail.cacheNotStorable":
    case "detail.cacheCookieShared":
    case "detail.cacheCookieCopy":
    case "detail.cacheCookieNotShared":
    case "detail.cacheNoMarker":
    case "detail.cacheRefused": {
      // Whether the response sent Cache-Control at all.
      const policy = settings.cache;
      if (!policy) return "state.unknown";
      return policy.directives.length > 0 || policy.otherDirectives > 0
        ? "state.present"
        : "state.absent";
    }
    default:
      return "state.unknown";
  }
}

function isHsts(value: unknown): value is HstsSettings {
  if (typeof value !== "object" || value === null) return false;
  const h = value as Record<string, unknown>;
  const age = h.maxAgeSeconds;
  return typeof h.includeSubdomains === "boolean" && (age === null || isDecimalSeconds(age));
}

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

/** Mirrors IntegrityPolicy in rules/integrity_policy.rs. */
export interface IntegrityPolicy {
  destinations: ("script" | "style")[];
  unreadable: boolean;
  blocked?: number;
  blockedExamples: PageResource[];
}

export interface IntegrityPolicies {
  enforced?: IntegrityPolicy;
  reportOnly?: IntegrityPolicy;
}

function isIntegrityPolicy(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const p = value as Record<string, unknown>;
  const destinations = p.destinations;
  const blocked = p.blocked ?? 0;
  return (
    Array.isArray(destinations) &&
    destinations.length <= 2 &&
    new Set(destinations).size === destinations.length &&
    destinations.every((d: unknown) => d === "script" || d === "style") &&
    typeof p.unreadable === "boolean" &&
    (!p.unreadable || destinations.length === 0) &&
    isCount(blocked) &&
    isResourceList(p.blockedExamples, blocked, /^https?:\/\/[^\s?#@]+$/, ["script", "style"])
  );
}

function isIntegrityPolicies(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const { enforced, reportOnly } = value as Record<string, unknown>;
  return (
    (enforced !== undefined || reportOnly !== undefined) &&
    (enforced === undefined || isIntegrityPolicy(enforced)) &&
    (reportOnly === undefined || isIntegrityPolicy(reportOnly))
  );
}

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

/** The fields of a security.txt file that were read. */
export interface SecurityFile {
  bytes: number;
  contacts: string[];
  contactCount: number;
  contactsInsecure: number;
  expires: string | null;
  expiresCount: number;
  canonicalCount: number;
  canonicalMatches: boolean;
  signed: boolean;
}

/** The security.txt check of a host. */
export interface SecurityTxt {
  address: string;
  status: number | null;
  end:
    | { kind: "found"; file: SecurityFile }
    | { kind: "missing" | "notText" | "tooLarge" }
    | { kind: "otherAddress"; location: string }
    | { kind: "failed"; key: string };
}

/** Mirrors MAX_NAMES in rules/reporting.rs and MAX_CONTACTS in security_txt.rs. */
const maxReportNames = 16;
const maxContacts = 5;

const isReportName = (value: unknown): value is string =>
  typeof value === "string" && /^[!-~]{1,64}$/.test(value);

function isNameList(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= maxReportNames && value.every(isReportName);
}

function isReporting(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const r = value as Record<string, unknown>;
  return (
    isNameList(r.endpoints) &&
    isNameList(r.insecureEndpoints) &&
    isNameList(r.legacyGroups) &&
    typeof r.endpointsUnreadable === "boolean" &&
    typeof r.truncated === "boolean" &&
    Array.isArray(r.targets) &&
    r.targets.length <= maxReportNames &&
    r.targets.every((target: unknown) => {
      if (typeof target !== "object" || target === null) return false;
      const { source, name } = target as Record<string, unknown>;
      return (
        typeof source === "string" && Object.hasOwn(reportHeaders, source) && isReportName(name)
      );
    }) &&
    isCount(r.otherTargets) &&
    isCount(r.reportUri) &&
    isCount(r.reportUriInsecure) &&
    r.reportUriInsecure <= r.reportUri
  );
}

/** Where a target's reports go, as browsers resolve its name. */
function resolveTarget(
  reporting: Reporting,
  target: Reporting["targets"][number],
): "endpoint" | "legacy" | "insecure" | "missing" {
  const nel = target.source === "nel";
  if (!nel && reporting.endpoints.includes(target.name)) return "endpoint";
  if (reporting.legacyGroups.includes(target.name)) return "legacy";
  if (!nel && reporting.insecureEndpoints.includes(target.name)) return "insecure";
  return "missing";
}

const rfc3339 = /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/;

function isSecurityFile(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const f = value as Record<string, unknown>;
  return (
    isCount(f.bytes) &&
    f.bytes <= 32 * 1024 &&
    isCount(f.contactCount) &&
    isCount(f.contactsInsecure) &&
    f.contactsInsecure <= f.contactCount &&
    Array.isArray(f.contacts) &&
    f.contacts.length <= maxContacts &&
    f.contacts.length <= f.contactCount &&
    f.contacts.every(
      (contact: unknown) =>
        typeof contact === "string" &&
        contact.length > 0 &&
        contact.length <= 2048 &&
        !/\p{Cc}/u.test(contact),
    ) &&
    isCount(f.expiresCount) &&
    (f.expires === null ||
      (typeof f.expires === "string" && rfc3339.test(f.expires) && f.expiresCount > 0)) &&
    isCount(f.canonicalCount) &&
    typeof f.canonicalMatches === "boolean" &&
    (!f.canonicalMatches || f.canonicalCount > 0) &&
    typeof f.signed === "boolean"
  );
}

function isSecurityTxt(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const s = value as Record<string, unknown>;
  const end = s.end as Record<string, unknown> | null;
  const status = s.status;
  if (
    !isEntryAddress(s.address) ||
    !(s.address as string).startsWith("https://") ||
    !(
      status === null ||
      (Number.isInteger(status) && (status as number) >= 100 && (status as number) <= 999)
    ) ||
    typeof end !== "object" ||
    end === null
  ) {
    return false;
  }
  switch (end.kind) {
    case "found":
      return isSecurityFile(end.file);
    case "missing":
    case "notText":
    case "tooLarge":
      return true;
    case "otherAddress":
      return isEntryAddress(end.location);
    case "failed":
      return typeof end.key === "string" && /^error\.[A-Za-z0-9.]{1,64}$/.test(end.key);
    default:
      return false;
  }
}

/** A saved address as the program writes it: http or https, no query, fragment or user. */
function isEntryAddress(value: unknown): boolean {
  return typeof value === "string" && value.length <= 2048 && /^https?:\/\/[^\s?#@]+$/.test(value);
}

function isHttpEntry(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const entry = value as Record<string, unknown>;
  const steps = entry.steps;
  const end = entry.end as Record<string, unknown> | null;
  if (!Array.isArray(steps) || steps.length > 6 || typeof end !== "object" || end === null)
    return false;
  const validSteps = steps.every(
    (step: unknown) =>
      typeof step === "object" &&
      step !== null &&
      isEntryAddress((step as Record<string, unknown>).address) &&
      Number.isInteger((step as Record<string, unknown>).status) &&
      ((step as Record<string, number>).status ?? 0) >= 100 &&
      ((step as Record<string, number>).status ?? 0) <= 999,
  );
  switch (end.kind) {
    case "page":
      return validSteps && steps.length > 0;
    case "otherAddress":
      return validSteps && steps.length > 0 && isEntryAddress(end.location);
    case "failed":
      return (
        validSteps && typeof end.key === "string" && /^error\.[A-Za-z0-9.]{1,64}$/.test(end.key)
      );
    default:
      return false;
  }
}

/** Mirrors MAX_PAGE_BYTES in page.rs. */
const maxPageBytes = 2 * 1024 * 1024;

/** Mirrors MAX_EXAMPLES in page/resources.rs. */
const maxExamples = 5;

const isCount = (value: unknown): value is number =>
  Number.isInteger(value) && (value as number) >= 0 && (value as number) <= 0xffff_ffff;

/** Addresses as the engine saves them: http or https, no query, fragment or user. */
function isResourceList(value: unknown, count: number, scheme: RegExp, kinds: readonly string[]) {
  return (
    Array.isArray(value) &&
    value.length <= maxExamples &&
    value.length <= count &&
    value.every((item: unknown) => {
      if (typeof item !== "object" || item === null) return false;
      const { kind, address } = item as Record<string, unknown>;
      return (
        typeof kind === "string" &&
        kinds.includes(kind) &&
        typeof address === "string" &&
        address.length <= 2048 &&
        scheme.test(address)
      );
    })
  );
}

function isInsecure(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const { forms, formsOtherHost, active, passive, examples } = value as Record<string, unknown>;
  return (
    isCount(forms) &&
    isCount(formsOtherHost) &&
    formsOtherHost <= forms &&
    isCount(active) &&
    isCount(passive) &&
    isResourceList(examples, forms + active + passive, /^http:\/\/[^\s?#@]+$/, resourceKinds)
  );
}

function isExternal(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const { total, unchecked, blocked, uncheckedExamples, blockedExamples } = value as Record<
    string,
    unknown
  >;
  const code = ["script", "style"];
  const address = /^https?:\/\/[^\s?#@]+$/;
  return (
    isCount(total) &&
    isCount(unchecked) &&
    isCount(blocked) &&
    unchecked + blocked <= total &&
    isResourceList(uncheckedExamples, unchecked, address, code) &&
    isResourceList(blockedExamples, blocked, address, code)
  );
}

/** Mirrors REFERRER_POLICIES in page/resources.rs. */
const referrerPolicies = [
  "no-referrer",
  "no-referrer-when-downgrade",
  "same-origin",
  "origin",
  "strict-origin",
  "origin-when-cross-origin",
  "strict-origin-when-cross-origin",
  "unsafe-url",
];

/** Mirrors MAX_ORIGINS and MAX_CODE_ITEMS in page/resources.rs. */
const maxOrigins = 20;
const maxCodeItems = 1000;

function isOriginList(value: unknown, count: number): boolean {
  return (
    Array.isArray(value) &&
    value.length <= maxOrigins &&
    value.length <= count &&
    value.every(
      (origin: unknown) =>
        typeof origin === "string" &&
        origin.length <= 2048 &&
        /^https?:\/\/[^\s/?#@]+$/.test(origin),
    )
  );
}

function isCspLoad(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const load = value as Record<string, unknown>;
  const { found, blocked, inlineBlocked, reportOnly, uncertain, more } = load;
  const { scriptOriginCount, styleOriginCount } = load;
  const code = ["script", "style"];
  const address = /^https?:\/\/[^\s?#@]+$/;
  return (
    isCount(found) &&
    found <= maxCodeItems &&
    isCount(blocked) &&
    isCount(inlineBlocked) &&
    isCount(reportOnly) &&
    isCount(uncertain) &&
    blocked + reportOnly + uncertain <= found &&
    inlineBlocked <= blocked &&
    typeof more === "boolean" &&
    isResourceList(load.blockedExamples, blocked - inlineBlocked, address, code) &&
    isResourceList(load.reportOnlyExamples, reportOnly, address, code) &&
    isCount(scriptOriginCount) &&
    isCount(styleOriginCount) &&
    scriptOriginCount + styleOriginCount <= found &&
    isOriginList(load.scriptOrigins, scriptOriginCount) &&
    isOriginList(load.styleOrigins, styleOriginCount)
  );
}

function isPageContent(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const page = value as Record<string, unknown>;
  const { bytes, end, metaPolicies, insecure, external, cspLoad, referrerMeta } = page;
  const read = end === "complete" || end === "limit" || end === "interrupted";
  return (
    Number.isInteger(bytes) &&
    (bytes as number) >= 0 &&
    (bytes as number) <= maxPageBytes &&
    Number.isInteger(metaPolicies) &&
    (metaPolicies as number) >= 0 &&
    (metaPolicies as number) <= 255 &&
    (read
      ? (insecure === undefined || isInsecure(insecure)) &&
        isExternal(external) &&
        isCspLoad(cspLoad) &&
        (referrerMeta === undefined ||
          (typeof referrerMeta === "string" && referrerPolicies.includes(referrerMeta)))
      : end === "unreadable" &&
        bytes === 0 &&
        metaPolicies === 0 &&
        insecure === undefined &&
        external === undefined &&
        cspLoad === undefined &&
        referrerMeta === undefined)
  );
}

function isCertificate(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const cert = value as Record<string, unknown>;
  const counts = cert.sanCounts;
  const validCount = (v: unknown) =>
    typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 65536;
  const utc = (v: unknown) =>
    typeof v === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v);
  return (
    utc(cert.issuedUtc) &&
    utc(cert.expiresUtc) &&
    Array.isArray(cert.sanNames) &&
    cert.sanNames.length <= 32 &&
    cert.sanNames.every(
      (v: unknown) => typeof v === "string" && /^[a-z0-9*.:\-]{1,253}$/i.test(v),
    ) &&
    (cert.issuerCommonName === null ||
      (typeof cert.issuerCommonName === "string" &&
        /^[ -~]{1,128}$/.test(cert.issuerCommonName))) &&
    (counts === null ||
      (typeof counts === "object" &&
        "dns" in counts &&
        validCount(counts.dns) &&
        "ip" in counts &&
        validCount(counts.ip)))
  );
}

/** Permissions and CORS request lists have structured fields, never facts. */
function isStructuredLabel(label: string) {
  return (
    label.startsWith("fact.permissions.") ||
    label === "fact.cors.methods" ||
    label === "fact.cors.headers"
  );
}

export function isObservedSettings(value: unknown): value is ObservedSettings {
  if (typeof value !== "object" || value === null) return false;
  const s = value as Record<string, unknown>;
  return (
    (s.permissionPolicies === undefined || isPermissionPolicies(s.permissionPolicies)) &&
    (s.csp === undefined || isCspInventory(s.csp)) &&
    (s.corsExposure == null || isCorsExposure(s.corsExposure)) &&
    (s.corsRequests == null || isCorsRequestLists(s.corsRequests)) &&
    (s.corsMaxAge == null || isCorsMaxAge(s.corsMaxAge)) &&
    (s.corsProbe == null || isCorsProbe(s.corsProbe)) &&
    (s.exposedFiles == null || isExposedFiles(s.exposedFiles)) &&
    (s.contentType == null || isDeclaredContentType(s.contentType)) &&
    (s.cookies === undefined || isCookieInventory(s.cookies)) &&
    (s.disclosure === undefined || isDisclosureInventory(s.disclosure)) &&
    (s.cache == null || isCachePolicy(s.cache)) &&
    (s.legacy == null || isLegacyHeaders(s.legacy)) &&
    (s.isolation == null || isIsolationPolicies(s.isolation)) &&
    (s.corsOrigin == null ||
      (typeof s.corsOrigin === "string" &&
        s.corsOrigin.length <= 4096 &&
        isWebOrigin(s.corsOrigin))) &&
    (s.certificate == null || isCertificate(s.certificate)) &&
    (s.httpEntry == null || isHttpEntry(s.httpEntry)) &&
    (s.page == null || isPageContent(s.page)) &&
    (s.reporting == null || isReporting(s.reporting)) &&
    (s.integrityPolicy == null || isIntegrityPolicies(s.integrityPolicy)) &&
    (s.securityTxt == null || isSecurityTxt(s.securityTxt)) &&
    Array.isArray(s.facts) &&
    s.facts.length <= 200 &&
    s.facts.every(
      (f: unknown) =>
        typeof f === "object" &&
        f !== null &&
        "labelKey" in f &&
        typeof f.labelKey === "string" &&
        f.labelKey.startsWith("fact.") &&
        !isStructuredLabel(f.labelKey) &&
        Object.hasOwn(en, f.labelKey) &&
        "valueKey" in f &&
        typeof f.valueKey === "string" &&
        f.valueKey.startsWith("value.") &&
        Object.hasOwn(en, f.valueKey),
    ) &&
    (s.hsts === null || isHsts(s.hsts)) &&
    (s.nosniff === null ||
      s.nosniff === "observed.absent" ||
      s.nosniff === "observed.repeated" ||
      s.nosniff === "observed.nosniffInvalid") &&
    (s.framing === null ||
      s.framing === "observed.xfoDeny" ||
      s.framing === "observed.xfoSameOrigin")
  );
}

export function settingFactRows(
  id: string,
  settings: ObservedSettings,
  t: (key: string) => string,
) {
  const rows = new Map<string, string[]>();
  if (id === "nosniff" && settings.contentType)
    rows.set("contentType.label", [contentTypeText(settings.contentType, t)]);
  for (const { labelKey, valueKey } of settings.facts) {
    if (!labelKey.startsWith(`fact.${id}.`)) continue;
    const values = rows.get(labelKey) ?? [];
    values.push(t(valueKey));
    rows.set(labelKey, values);
  }
  if (id === "cors" && settings.corsOrigin) rows.set("finding.corsOrigin", [settings.corsOrigin]);
  const page = settings.page;
  if (page && (id === "csp" || id === "mixed" || id === "integrity" || id === "cspload")) {
    rows.set("page.read", [
      page.end === "unreadable"
        ? t("page.unreadable")
        : fill(t(`page.${page.end}`), { bytes: page.bytes }),
    ]);
  }
  const listed = (list: PageResource[]) =>
    list.map((item) => `${item.address} (${t(`resource.${item.kind}`)})`).join(", ");
  if (id === "mixed" && page?.insecure) {
    const found = page.insecure;
    rows.set("mixed.found", [
      fill(t("mixed.counts"), {
        forms: found.forms,
        active: found.active,
        passive: found.passive,
      }),
    ]);
    if (found.examples.length > 0) rows.set("mixed.examples", [listed(found.examples)]);
  }
  if (id === "integrity" && page?.external) {
    const found = page.external;
    rows.set("integrity.found", [
      fill(t("integrity.counts"), {
        total: found.total,
        unchecked: found.unchecked,
        blocked: found.blocked,
      }),
    ]);
    if (found.uncheckedExamples.length > 0) {
      rows.set("integrity.unchecked", [listed(found.uncheckedExamples)]);
    }
    if (found.blockedExamples.length > 0) {
      rows.set("integrity.blocked", [listed(found.blockedExamples)]);
    }
  }
  if (id === "referrer" && page?.referrerMeta) {
    rows.set("page.referrerMeta", [page.referrerMeta]);
  }
  if (id === "cspload" && page?.cspLoad) {
    const found = page.cspLoad;
    rows.set("cspLoad.found", [
      fill(t("cspLoad.counts"), {
        found: found.found,
        blocked: found.blocked,
        inline: found.inlineBlocked,
        reportOnly: found.reportOnly,
        uncertain: found.uncertain,
      }),
    ]);
    if (found.blockedExamples.length > 0) {
      rows.set("cspLoad.blocked", [listed(found.blockedExamples)]);
    }
    if (found.reportOnlyExamples.length > 0) {
      rows.set("cspLoad.reportOnly", [listed(found.reportOnlyExamples)]);
    }
    const origins = (list: string[], count: number) => {
      const more = count - list.length;
      const shown = list.join(", ");
      return more > 0 ? `${shown} ${fill(t("cspLoad.andMore"), { count: more })}` : shown;
    };
    if (found.scriptOrigins.length > 0) {
      rows.set("cspLoad.scriptOrigins", [origins(found.scriptOrigins, found.scriptOriginCount)]);
    }
    if (found.styleOrigins.length > 0) {
      rows.set("cspLoad.styleOrigins", [origins(found.styleOrigins, found.styleOriginCount)]);
    }
  }
  if (id === "csp" && page) {
    if (page.end !== "unreadable") {
      rows.set("page.metaCsp", [
        page.metaPolicies === 0
          ? t("page.metaCspNone")
          : fill(t("page.metaCspCount"), { count: page.metaPolicies }),
      ]);
    }
  }
  if (id === "integrity" && settings.integrityPolicy) {
    const covers = (policy: IntegrityPolicy) => {
      if (policy.unreadable) return t("integrityPolicy.unreadable");
      const kinds = policy.destinations;
      const what = t(
        kinds.length === 0
          ? "integrityPolicy.nothing"
          : kinds.length === 2
            ? "integrityPolicy.scriptsStyles"
            : kinds[0] === "script"
              ? "integrityPolicy.scripts"
              : "integrityPolicy.styles",
      );
      return policy.blocked === undefined
        ? what
        : fill(t("integrityPolicy.value"), { covers: what, blocked: policy.blocked });
    };
    for (const [key, examplesKey, policy] of [
      [
        "integrityPolicy.enforced",
        "integrityPolicy.blockedExamples",
        settings.integrityPolicy.enforced,
      ],
      [
        "integrityPolicy.reportOnly",
        "integrityPolicy.reportOnlyExamples",
        settings.integrityPolicy.reportOnly,
      ],
    ] as const) {
      if (!policy) continue;
      rows.set(key, [covers(policy)]);
      if (policy.blockedExamples.length > 0) {
        rows.set(examplesKey, [policy.blockedExamples.map((e) => e.address).join(", ")]);
      }
    }
  }
  if (id === "reporting" && settings.reporting) {
    const found = settings.reporting;
    if (found.endpoints.length > 0) rows.set("reporting.endpoints", [found.endpoints.join(", ")]);
    if (found.insecureEndpoints.length > 0) {
      rows.set("reporting.insecureEndpoints", [found.insecureEndpoints.join(", ")]);
    }
    if (found.endpointsUnreadable) {
      rows.set("reporting.unreadable", [t("reporting.unreadableValue")]);
    }
    if (found.legacyGroups.length > 0) {
      rows.set("reporting.legacyGroups", [found.legacyGroups.join(", ")]);
    }
    if (found.targets.length > 0) {
      const states = {
        endpoint: "reporting.stateEndpoint",
        legacy: "reporting.stateLegacy",
        insecure: "reporting.stateInsecure",
        missing: "reporting.stateMissing",
      } as const;
      const targets = found.targets.map((target) =>
        fill(t("reporting.target"), {
          header: reportHeaders[target.source],
          name: target.name,
          state: t(states[resolveTarget(found, target)]),
        }),
      );
      rows.set("reporting.targets", [targets.join("; ")]);
    }
    if (found.otherTargets > 0) rows.set("reporting.otherTargets", [String(found.otherTargets)]);
    if (found.reportUri > 0) {
      rows.set("reporting.reportUri", [
        fill(t("reporting.reportUriCounts"), {
          count: found.reportUri,
          insecure: found.reportUriInsecure,
        }),
      ]);
    }
  }
  if (id === "securitytxt" && settings.securityTxt) {
    const found = settings.securityTxt;
    rows.set("securityTxt.address", [
      found.status === null
        ? found.address
        : fill(t("securityTxt.addressStatus"), { address: found.address, status: found.status }),
    ]);
    const end = found.end;
    if (end.kind === "otherAddress") {
      rows.set("securityTxt.redirect", [end.location]);
    } else if (end.kind === "failed") {
      rows.set("securityTxt.result", [t(end.key)]);
    } else if (end.kind === "found") {
      const file = end.file;
      const more = file.contactCount - file.contacts.length;
      rows.set("securityTxt.contacts", [
        file.contacts.length === 0
          ? t("securityTxt.noContact")
          : file.contacts.join(", ") +
            (more > 0 ? ` ${fill(t("securityTxt.andMore"), { count: more })}` : ""),
      ]);
      if (file.contactsInsecure > 0) {
        rows.set("securityTxt.contactsInsecure", [String(file.contactsInsecure)]);
      }
      rows.set("securityTxt.expires", [
        file.expiresCount === 0
          ? t("securityTxt.expiresMissing")
          : file.expiresCount > 1
            ? fill(t("securityTxt.expiresMany"), { count: file.expiresCount })
            : (file.expires ?? t("securityTxt.expiresUnreadable")),
      ]);
      if (file.canonicalCount > 0) {
        rows.set("securityTxt.canonical", [
          t(file.canonicalMatches ? "securityTxt.canonicalMatches" : "securityTxt.canonicalOther"),
        ]);
      }
      if (file.signed) rows.set("securityTxt.signed", [t("securityTxt.signedValue")]);
    } else {
      rows.set("securityTxt.result", [t(`securityTxt.${end.kind}`)]);
    }
  }
  if (id === "redirect" && settings.httpEntry) {
    const entry = settings.httpEntry;
    if (entry.steps.length > 0) {
      rows.set("redirect.steps", [
        entry.steps.map((step) => `${step.address} (${step.status})`).join(" → "),
      ]);
    }
    if (entry.end.kind === "otherAddress") rows.set("redirect.notFollowed", [entry.end.location]);
    if (entry.end.kind === "failed") rows.set("redirect.stopped", [t(entry.end.key)]);
  }
  if (id === "https" && settings.certificate) {
    const c = settings.certificate;
    rows.set("cert.issued", [c.issuedUtc]);
    rows.set("cert.expires", [c.expiresUtc]);
    if (c.sanNames.length) rows.set("cert.sanList", c.sanNames);
    rows.set("cert.issuer", [c.issuerCommonName ?? t("value.unassessed")]);
    rows.set("cert.san", [
      c.sanCounts
        ? t("cert.sanCounts")
            .replace("{dns}", String(c.sanCounts.dns))
            .replace("{ip}", String(c.sanCounts.ip))
        : t("value.unassessed"),
    ]);
  }
  const result = Array.from(rows, ([key, values]) => ({
    key,
    label: t(key),
    value: values.join(", "),
  }));
  return result;
}

export function settingRows(id: string, settings: ObservedSettings, t: (key: string) => string) {
  const rows = settingFactRows(id, settings, t);
  if (id === "cors" && settings.corsRequests)
    rows.push(...corsRequestRows(settings.corsRequests, t));
  if (id === "cors" && settings.corsExposure)
    rows.push(...corsExposureRows(settings.corsExposure, t));
  if (id === "cors" && settings.corsMaxAge) rows.push(...corsMaxAgeRows(settings.corsMaxAge, t));
  if (id === "cors" && settings.corsProbe) rows.push(...corsProbeRows(settings.corsProbe, t));
  if (id === "exposedfiles" && settings.exposedFiles)
    rows.push(...exposedFileRows(settings.exposedFiles, t));
  if (id === "csp" && settings.csp) rows.push(...cspRows(settings.csp, t));
  if (id === "cookies" && settings.cookies) rows.push(...cookieRows(settings.cookies, t));
  if (id === "disclosure" && settings.disclosure)
    rows.push(...disclosureRows(settings.disclosure, t));
  if (id === "cache" && settings.cache) rows.push(...cacheRows(settings.cache, t));
  if (id === "isolation" && settings.isolation) rows.push(...isolationRows(settings.isolation, t));
  if (id === "legacy" && settings.legacy) rows.push(...legacyRows(settings.legacy, t));
  return rows;
}

/** A note that qualifies the evidence of a check. Mirrors evidence_note in Rust. */
export function evidenceNote(id: string, rows: number): string | undefined {
  switch (id) {
    case "cors":
      return rows > 0 ? "finding.corsDeclarations" : undefined;
    case "exposedfiles":
      return rows > 0 ? "exposedFiles.scope" : undefined;
    case "cookies":
      return "cookie.scope";
    case "disclosure":
      return "disclosure.scope";
    case "cache":
      return "cache.scope";
    case "isolation":
      return "isolation.scope";
    case "legacy":
      return "legacy.scope";
    default:
      return undefined;
  }
}

export function observedSetting(
  finding: Finding,
  settings: ObservedSettings,
  t: (key: string) => string,
): string {
  if (finding.id === "csp" && settings.csp) {
    const counts = cspCounts(settings.csp, t);
    return typeof settings.csp.enforced === "object" && settings.csp.enforced.policies.length === 1
      ? t("csp.singleSummary")
          .replace("{counts}", counts)
          .replace("{setting}", t(finding.detailKey.replace("detail.", "observed.")))
      : counts;
  }
  if (
    [
      "detail.https",
      "detail.httpsAfterHttp",
      "detail.certificateRenewalDue",
      "detail.certificateEndsSoon",
    ].includes(finding.detailKey)
  ) {
    const version = settings.facts.find((fact) => fact.labelKey === "fact.https.tls")?.valueKey;
    if (version && ["value.tls10", "value.tls11", "value.tls12", "value.tls13"].includes(version)) {
      return t("observed.transportWithTls")
        .replace("{transport}", t(finding.detailKey.replace("detail.", "observed.")))
        .replace("{version}", t(version));
    }
  }
  if (finding.id === "hsts" && settings.hsts) {
    return t("observed.hstsSettings")
      .replace("{seconds}", settings.hsts.maxAgeSeconds ?? t("observed.ageOverflow"))
      .replace(
        "{subdomains}",
        t(settings.hsts.includeSubdomains ? "observed.included" : "observed.omitted"),
      );
  }
  if (finding.id === "nosniff") {
    const setting = t(settings.nosniff ?? finding.detailKey.replace(/^detail\./, "observed."));
    const type = settings.contentType;
    return type && typeof type === "object"
      ? t("contentType.summary")
          .replace("{setting}", () => setting)
          .replace("{type}", () => type.mediaType)
      : setting;
  }
  if (finding.id === "framing" && settings.framing) return t(settings.framing);
  return t(finding.detailKey.replace(/^detail\./, "observed."));
}
