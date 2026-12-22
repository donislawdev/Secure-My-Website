import { isSavedName } from "./domainName.ts";
import { factRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { hasOnly, isCount, isRecord } from "./savedValues.ts";

/** What happens to mail from a server the record does not name, as its text key ends. */
const others = ["refused", "suspicious", "noOpinion", "allowed"] as const;

interface SpfRecord {
  /** Null when the record that says it could not be read. */
  others: (typeof others)[number] | null;
  lookups: number;
  dependsOnMessage: boolean;
  unanswered: boolean;
}

type SpfProblem =
  | { kind: "several"; domain: string; count: number }
  | { kind: "term"; domain: string; term: string }
  | { kind: "included"; domain: string }
  | { kind: "lookups" };

/** The SPF record of a domain with the records it includes. */
export type Spf =
  | { kind: "found"; record: SpfRecord }
  | { kind: "broken"; problem: SpfProblem }
  | { kind: "missing" | "noAnswer" };

/** Mirrors MAX_LOOKUPS and MAX_TERM_BYTES in mail/spf.rs. */
const maxLookups = 10;
const maxTermLength = 120;

function isSpfRecord(value: unknown) {
  if (!isRecord(value)) return false;
  return (
    hasOnly(value, ["others", "lookups", "dependsOnMessage", "unanswered"]) &&
    (value.others === null || others.some((known) => known === value.others)) &&
    isCount(value.lookups) &&
    value.lookups <= maxLookups &&
    typeof value.dependsOnMessage === "boolean" &&
    typeof value.unanswered === "boolean"
  );
}

function isProblem(value: unknown) {
  if (!isRecord(value)) return false;
  const { kind, domain, count, term } = value;
  switch (kind) {
    case "several":
      return (
        hasOnly(value, ["kind", "domain", "count"]) &&
        isSavedName(domain) &&
        isCount(count) &&
        count > 1
      );
    case "term":
      return (
        hasOnly(value, ["kind", "domain", "term"]) &&
        isSavedName(domain) &&
        typeof term === "string" &&
        term.length <= maxTermLength &&
        /^[!-~]+$/.test(term)
      );
    case "included":
      return hasOnly(value, ["kind", "domain"]) && isSavedName(domain);
    default:
      return hasOnly(value, ["kind"]) && kind === "lookups";
  }
}

export function isSpf(value: unknown): value is Spf {
  if (!isRecord(value)) return false;
  switch (value.kind) {
    case "found":
      return hasOnly(value, ["kind", "record"]) && isSpfRecord(value.record);
    case "broken":
      return hasOnly(value, ["kind", "problem"]) && isProblem(value.problem);
    default:
      return hasOnly(value, ["kind"]) && (value.kind === "missing" || value.kind === "noAnswer");
  }
}

function problemText(problem: SpfProblem, t: Translate) {
  switch (problem.kind) {
    case "several":
      return fill(t("spf.several"), { domain: problem.domain, count: problem.count });
    case "term":
      return fill(t("spf.term"), { domain: problem.domain, term: problem.term });
    case "included":
      return fill(t("spf.included"), { domain: problem.domain });
    case "lookups":
      return fill(t("spf.tooMany"), { max: maxLookups });
  }
}

export function spfRows(spf: Spf, t: Translate): FactRow[] {
  switch (spf.kind) {
    case "found": {
      const { record } = spf;
      const atLeast = record.dependsOnMessage || record.unanswered;
      const lookups = t(atLeast ? "spf.lookupsAtLeast" : "spf.lookupsValue");
      return [
        factRow("spf.others", t(`spf.${record.others ?? "notRead"}`), t),
        factRow("spf.lookups", fill(lookups, { count: record.lookups, max: maxLookups }), t),
      ];
    }
    case "broken":
      return [factRow("spf.problem", problemText(spf.problem, t), t)];
    case "missing":
    case "noAnswer":
      return [];
  }
}
