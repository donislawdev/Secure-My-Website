import { factRow, listRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import {
  describedResources,
  isCodeList,
  isInsecureList,
  type PageResource,
} from "./pageResource.ts";
import { isCount, isRecord } from "./savedValues.ts";

/** http:// addresses, for an https page. */
interface InsecureResources {
  forms: number;
  formsOtherHost: number;
  active: number;
  passive: number;
  examples: PageResource[];
}

/** Scripts and stylesheets from other origins. */
interface ExternalCode {
  total: number;
  unchecked: number;
  blocked: number;
  uncheckedExamples: PageResource[];
  blockedExamples: PageResource[];
}

/** How the CSP treats the scripts and stylesheets of the page. */
interface CspLoad {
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
}

/** How much of the HTML of the page was checked, and what it loads. */
export interface PageContent {
  bytes: number;
  end: "complete" | "limit" | "interrupted" | "unreadable";
  metaPolicies: number;
  /** The policy of `<meta name="referrer">`, which replaces the header. */
  referrerMeta?: string;
  insecure?: InsecureResources;
  external?: ExternalCode;
  cspLoad?: CspLoad;
}

/** Mirrors MAX_PAGE_BYTES in page.rs. */
const maxPageBytes = 2 * 1024 * 1024;

/** Mirrors MAX_ORIGINS and MAX_CODE_ITEMS in page/resources.rs. */
const maxOrigins = 20;
const maxCodeItems = 1000;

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

function isInsecure(value: unknown): boolean {
  if (!isRecord(value)) return false;
  const { forms, formsOtherHost, active, passive, examples } = value;
  return (
    isCount(forms) &&
    isCount(formsOtherHost) &&
    formsOtherHost <= forms &&
    isCount(active) &&
    isCount(passive) &&
    isInsecureList(examples, forms + active + passive)
  );
}

function isExternal(value: unknown): boolean {
  if (!isRecord(value)) return false;
  const { total, unchecked, blocked } = value;
  return (
    isCount(total) &&
    isCount(unchecked) &&
    isCount(blocked) &&
    unchecked + blocked <= total &&
    isCodeList(value.uncheckedExamples, unchecked) &&
    isCodeList(value.blockedExamples, blocked)
  );
}

const isOrigin = (value: unknown) =>
  typeof value === "string" && value.length <= 2048 && /^https?:\/\/[^\s/?#@]+$/.test(value);

const isOriginList = (value: unknown, count: number) =>
  Array.isArray(value) &&
  value.length <= maxOrigins &&
  value.length <= count &&
  value.every(isOrigin);

function isCspLoad(value: unknown): boolean {
  if (!isRecord(value)) return false;
  const { found, blocked, inlineBlocked, reportOnly, uncertain, more } = value;
  const { scriptOriginCount, styleOriginCount } = value;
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
    isCodeList(value.blockedExamples, blocked - inlineBlocked) &&
    isCodeList(value.reportOnlyExamples, reportOnly) &&
    isCount(scriptOriginCount) &&
    isCount(styleOriginCount) &&
    scriptOriginCount + styleOriginCount <= found &&
    isOriginList(value.scriptOrigins, scriptOriginCount) &&
    isOriginList(value.styleOrigins, styleOriginCount)
  );
}

function isReadPage(page: Record<string, unknown>): boolean {
  const { insecure, referrerMeta } = page;
  return (
    (insecure === undefined || isInsecure(insecure)) &&
    isExternal(page.external) &&
    isCspLoad(page.cspLoad) &&
    (referrerMeta === undefined || (referrerPolicies as unknown[]).includes(referrerMeta))
  );
}

/** A page the program could not read says nothing about what is in it. */
const isUnreadPage = (page: Record<string, unknown>) =>
  page.bytes === 0 &&
  page.metaPolicies === 0 &&
  page.insecure === undefined &&
  page.external === undefined &&
  page.cspLoad === undefined &&
  page.referrerMeta === undefined;

export function isPageContent(value: unknown): value is PageContent {
  if (!isRecord(value)) return false;
  const { bytes, metaPolicies } = value;
  if (!isCount(bytes) || bytes > maxPageBytes || !isCount(metaPolicies) || metaPolicies > 255)
    return false;
  switch (value.end) {
    case "complete":
    case "limit":
    case "interrupted":
      return isReadPage(value);
    case "unreadable":
      return isUnreadPage(value);
    default:
      return false;
  }
}

function insecureRows(found: InsecureResources, t: Translate): FactRow[] {
  const { forms, active, passive } = found;
  return [
    factRow("mixed.found", fill(t("mixed.counts"), { forms, active, passive }), t),
    ...listRow("mixed.examples", describedResources(found.examples, t), t),
  ];
}

function externalRows(found: ExternalCode, t: Translate): FactRow[] {
  const { total, unchecked, blocked } = found;
  return [
    factRow("integrity.found", fill(t("integrity.counts"), { total, unchecked, blocked }), t),
    ...listRow("integrity.unchecked", describedResources(found.uncheckedExamples, t), t),
    ...listRow("integrity.blocked", describedResources(found.blockedExamples, t), t),
  ];
}

/** The origins that were kept, and how many more there were. */
function originRow(key: string, origins: string[], count: number, t: Translate): FactRow[] {
  if (origins.length === 0) return [];
  const more = count - origins.length;
  const shown = origins.join(", ");
  const rest = more > 0 ? ` ${fill(t("cspLoad.andMore"), { count: more })}` : "";
  return [factRow(key, shown + rest, t)];
}

function cspLoadRows(load: CspLoad, t: Translate): FactRow[] {
  const counts = fill(t("cspLoad.counts"), {
    found: load.found,
    blocked: load.blocked,
    inline: load.inlineBlocked,
    reportOnly: load.reportOnly,
    uncertain: load.uncertain,
  });
  return [
    factRow("cspLoad.found", counts, t),
    ...listRow("cspLoad.blocked", describedResources(load.blockedExamples, t), t),
    ...listRow("cspLoad.reportOnly", describedResources(load.reportOnlyExamples, t), t),
    ...originRow("cspLoad.scriptOrigins", load.scriptOrigins, load.scriptOriginCount, t),
    ...originRow("cspLoad.styleOrigins", load.styleOrigins, load.styleOriginCount, t),
  ];
}

function metaCspRows({ end, metaPolicies }: PageContent, t: Translate): FactRow[] {
  if (end === "unreadable") return [];
  const found =
    metaPolicies === 0
      ? t("page.metaCspNone")
      : fill(t("page.metaCspCount"), { count: metaPolicies });
  return [factRow("page.metaCsp", found, t)];
}

/** How much of the page was read, the first row of each check that reads it. */
const readRow = ({ end, bytes }: PageContent, t: Translate) =>
  factRow(
    "page.read",
    end === "unreadable" ? t("page.unreadable") : fill(t(`page.${end}`), { bytes }),
    t,
  );

/** What the check `id` found in the HTML of the page. */
export function pageRows(id: string, page: PageContent, t: Translate): FactRow[] {
  switch (id) {
    case "csp":
      return [readRow(page, t), ...metaCspRows(page, t)];
    case "mixed":
      return [readRow(page, t), ...(page.insecure ? insecureRows(page.insecure, t) : [])];
    case "integrity":
      return [readRow(page, t), ...(page.external ? externalRows(page.external, t) : [])];
    case "cspload":
      return [readRow(page, t), ...(page.cspLoad ? cspLoadRows(page.cspLoad, t) : [])];
    case "referrer":
      return page.referrerMeta ? [factRow("page.referrerMeta", page.referrerMeta, t)] : [];
    default:
      return [];
  }
}
