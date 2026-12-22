import { factRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { hasOnly, isCount, isRecord } from "./savedValues.ts";

/** The certificate authorities named by the records of one kind. None named means nobody. */
interface Issuers {
  names: string[];
  count: number;
  unreadable: number;
  conditions: boolean;
}

/** The CAA records that count for a host. */
interface CaaRecords {
  domain: string;
  /** Null when no record limits ordinary certificates. */
  issue: Issuers | null;
  /** Null when `issue` decides about wildcard certificates as well. */
  issueWildcard: Issuers | null;
  unknownCritical: boolean;
}

/** Who may issue certificates for a host, as its DNS says. */
export interface Caa {
  host: string;
  end: { kind: "found"; records: CaaRecords } | { kind: "missing" | "notPublic" | "noAnswer" };
}

/** Mirrors MAX_ISSUERS in caa.rs. */
const maxIssuers = 10;

const hostName = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

const isHostName = (value: unknown) =>
  typeof value === "string" && value.length <= 253 && hostName.test(value);

/** The host, then each parent domain up to the top-level one, as they were asked about. */
const levels = (host: string) =>
  host.split(".").map((_, index, labels) => labels.slice(index).join("."));

function isIssuers(value: unknown): value is Issuers {
  if (!isRecord(value)) return false;
  const { names, count, unreadable, conditions } = value;
  return (
    hasOnly(value, ["names", "count", "unreadable", "conditions"]) &&
    isCount(count) &&
    isCount(unreadable) &&
    typeof conditions === "boolean" &&
    Array.isArray(names) &&
    names.length <= maxIssuers &&
    names.length <= count &&
    (count === 0) === (names.length === 0) &&
    names.every(isHostName)
  );
}

function isCaaRecords(value: unknown, host: string) {
  if (!isRecord(value)) return false;
  const { domain, issue, issueWildcard, unknownCritical } = value;
  return (
    hasOnly(value, ["domain", "issue", "issueWildcard", "unknownCritical"]) &&
    typeof domain === "string" &&
    levels(host).includes(domain) &&
    (issue === null || isIssuers(issue)) &&
    (issueWildcard === null || isIssuers(issueWildcard)) &&
    typeof unknownCritical === "boolean"
  );
}

function isEnd(end: unknown, host: string) {
  if (!isRecord(end)) return false;
  if (end.kind === "found") {
    return hasOnly(end, ["kind", "records"]) && isCaaRecords(end.records, host);
  }
  return (
    hasOnly(end, ["kind"]) &&
    (end.kind === "missing" || end.kind === "notPublic" || end.kind === "noAnswer")
  );
}

export function isCaa(value: unknown): value is Caa {
  if (!isRecord(value)) return false;
  const { host, end } = value;
  return (
    hasOnly(value, ["host", "end"]) &&
    typeof host === "string" &&
    host.length <= 253 &&
    /^[!-~]+$/.test(host) &&
    isEnd(end, host)
  );
}

function issuersText(issuers: Issuers | null, t: Translate) {
  if (!issuers) return t("caa.anyone");
  if (issuers.names.length === 0) return t("caa.nobody");
  const more = issuers.count - issuers.names.length;
  const rest = more > 0 ? ` ${fill(t("caa.andMore"), { count: more })}` : "";
  return issuers.names.join(", ") + rest;
}

/** The rows name who may issue each kind of certificate, whatever kind of record says it. */
function recordRows(records: CaaRecords, t: Translate): FactRow[] {
  const { domain, issue, issueWildcard, unknownCritical } = records;
  const rows = [
    factRow("caa.domain", domain, t),
    factRow("caa.issue", issuersText(issue, t), t),
    factRow("caa.wildcard", issuersText(issueWildcard ?? issue, t), t),
  ];
  const both = [issue, issueWildcard].filter((issuers) => issuers !== null);
  if (both.some((issuers) => issuers.conditions)) {
    rows.push(factRow("caa.conditions", t("caa.conditionsValue"), t));
  }
  const unreadable = both.reduce((sum, issuers) => sum + issuers.unreadable, 0);
  if (unreadable > 0) rows.push(factRow("caa.unreadable", String(unreadable), t));
  if (unknownCritical) rows.push(factRow("caa.critical", t("caa.criticalValue"), t));
  return rows;
}

export function caaRows({ host, end }: Caa, t: Translate): FactRow[] {
  switch (end.kind) {
    case "found":
      return recordRows(end.records, t);
    case "missing":
    case "noAnswer":
      return [factRow("caa.asked", levels(host).join(", "), t)];
    case "notPublic":
      return [];
  }
}
