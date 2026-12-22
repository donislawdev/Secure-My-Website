import { levels } from "./domainName.ts";
import { factRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { hasOnly, isCount, isRecord } from "./savedValues.ts";

/** What a domain asks receivers to do with forged mail, as its text key ends. */
const policies = ["none", "quarantine", "reject"] as const;

type Policy = (typeof policies)[number];

interface DmarcRecord {
  /** The domain asked about, or the public suffix above it. */
  domain: string;
  /** Null when receivers cannot read it. */
  policy: Policy | null;
  subdomains: Policy | null;
  testing: boolean;
  reports: boolean;
}

/** The DMARC record that counts for a domain. */
export type Dmarc =
  | { kind: "found"; record: DmarcRecord }
  | { kind: "several"; count: number }
  | { kind: "unreadable" | "missing" | "noAnswer" };

const isPolicy = (value: unknown) => value === null || policies.some((policy) => policy === value);

function isDmarcRecord(value: unknown, asked: string) {
  if (!isRecord(value)) return false;
  const { domain, policy, subdomains, testing, reports } = value;
  return (
    hasOnly(value, ["domain", "policy", "subdomains", "testing", "reports"]) &&
    typeof domain === "string" &&
    levels(asked).includes(domain) &&
    isPolicy(policy) &&
    isPolicy(subdomains) &&
    (policy === null) === (subdomains === null) &&
    typeof testing === "boolean" &&
    typeof reports === "boolean"
  );
}

/** `asked` is the domain the record was looked up for. */
export function isDmarc(value: unknown, asked: string): value is Dmarc {
  if (!isRecord(value)) return false;
  const { kind, record, count } = value;
  switch (kind) {
    case "found":
      return hasOnly(value, ["kind", "record"]) && isDmarcRecord(record, asked);
    case "several":
      return hasOnly(value, ["kind", "count"]) && isCount(count) && count > 1;
    default:
      return (
        hasOnly(value, ["kind"]) &&
        (kind === "unreadable" || kind === "missing" || kind === "noAnswer")
      );
  }
}

function recordRows(record: DmarcRecord, asked: string, t: Translate): FactRow[] {
  const policy = (value: Policy | null) => t(`dmarc.${value ?? "notRead"}`);
  const rows = record.domain === asked ? [] : [factRow("dmarc.domain", record.domain, t)];
  rows.push(factRow("dmarc.policy", policy(record.policy), t));
  if (record.subdomains !== record.policy) {
    rows.push(factRow("dmarc.subdomains", policy(record.subdomains), t));
  }
  if (record.testing) rows.push(factRow("dmarc.testing", t("dmarc.testingValue"), t));
  const reports = record.reports ? "dmarc.reportsAsked" : "dmarc.reportsNot";
  return [...rows, factRow("dmarc.reports", t(reports), t)];
}

export function dmarcRows(dmarc: Dmarc, asked: string, t: Translate): FactRow[] {
  switch (dmarc.kind) {
    case "found":
      return recordRows(dmarc.record, asked, t);
    case "several":
      return [factRow("dmarc.problem", fill(t("dmarc.several"), { count: dmarc.count }), t)];
    case "unreadable":
      return [factRow("dmarc.problem", t("dmarc.unreadable"), t)];
    case "missing":
    case "noAnswer":
      return [];
  }
}
