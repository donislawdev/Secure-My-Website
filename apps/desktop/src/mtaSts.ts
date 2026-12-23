import { isSavedName, levels } from "./domainName.ts";
import { factRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import {
  hasOnly,
  isAllOrTheMost,
  isCount,
  isErrorWithText,
  isOneOf,
  isRecord,
} from "./savedValues.ts";

const modes = ["enforce", "testing", "none"] as const;

/** The fields a policy file has to have, by their names in a report and in the file. */
const fields = { version: "version", mode: "mode", maxAge: "max_age", mx: "mx" } as const;

interface Policy {
  mode: (typeof modes)[number];
  maxAgeSeconds: number;
  /** Mail servers of the domain the policy does not name, the first few of them. */
  leftOut: string[];
  leftOutCount: number;
}

type FileProblem =
  | { kind: "failed"; key: string }
  | { kind: "status"; status: number }
  | { kind: "notText" | "tooLarge" }
  | { kind: "field"; field: keyof typeof fields };

type RecordProblem = { kind: "several"; count: number } | { kind: "unreadable" };

/** Ends that carry nothing more. */
const bare = ["missing", "noMail", "noAnswer", "notPublic"] as const;

/** Whether mail to a domain has to arrive encrypted. */
export interface MtaSts {
  domain: string;
  /** Whether the domain asks for reports about failed encryption. Null when it did not say. */
  reports: boolean | null;
  end:
    | { kind: "policy"; policy: Policy }
    | { kind: "badFile"; problem: FileProblem }
    | { kind: "badRecord"; problem: RecordProblem }
    /** A site under a name many sites share. */
    | { kind: "shared"; suffix: string }
    | { kind: (typeof bare)[number] };
}

/** Mirrors MAX_LEFT_OUT in mta_sts.rs. */
const maxLeftOut = 5;
const maxSeconds = 9_999_999_999;

function isPolicy(value: unknown) {
  if (!isRecord(value)) return false;
  const { mode, maxAgeSeconds, leftOut, leftOutCount } = value;
  return (
    hasOnly(value, ["mode", "maxAgeSeconds", "leftOut", "leftOutCount"]) &&
    isOneOf(mode, modes) &&
    Number.isInteger(maxAgeSeconds) &&
    (maxAgeSeconds as number) >= 0 &&
    (maxAgeSeconds as number) <= maxSeconds &&
    isAllOrTheMost(leftOut, leftOutCount, maxLeftOut) &&
    leftOut.every(isSavedName) &&
    (mode !== "none" || leftOut.length === 0)
  );
}

function isFileProblem(value: unknown) {
  if (!isRecord(value)) return false;
  switch (value.kind) {
    case "failed":
      return hasOnly(value, ["kind", "key"]) && isErrorWithText(value.key);
    case "status":
      return (
        hasOnly(value, ["kind", "status"]) &&
        isCount(value.status) &&
        value.status >= 100 &&
        value.status <= 599 &&
        value.status !== 200
      );
    case "field":
      return (
        hasOnly(value, ["kind", "field"]) &&
        typeof value.field === "string" &&
        Object.hasOwn(fields, value.field)
      );
    default:
      return hasOnly(value, ["kind"]) && isOneOf(value.kind, ["notText", "tooLarge"]);
  }
}

function isRecordProblem(value: unknown) {
  if (!isRecord(value)) return false;
  return value.kind === "several"
    ? hasOnly(value, ["kind", "count"]) && isCount(value.count) && value.count > 1
    : hasOnly(value, ["kind"]) && value.kind === "unreadable";
}

function isEnd(end: unknown, domain: string) {
  if (!isRecord(end)) return false;
  switch (end.kind) {
    case "policy":
      return hasOnly(end, ["kind", "policy"]) && isPolicy(end.policy);
    case "badFile":
      return hasOnly(end, ["kind", "problem"]) && isFileProblem(end.problem);
    case "badRecord":
      return hasOnly(end, ["kind", "problem"]) && isRecordProblem(end.problem);
    case "shared":
      return (
        hasOnly(end, ["kind", "suffix"]) &&
        typeof end.suffix === "string" &&
        levels(domain).slice(1).includes(end.suffix)
      );
    default:
      return hasOnly(end, ["kind"]) && isOneOf(end.kind, bare);
  }
}

export function isMtaSts(value: unknown): value is MtaSts {
  if (!isRecord(value)) return false;
  const { domain, end } = value;
  const reports = value.reports ?? null;
  return (
    hasOnly(value, ["domain", "reports", "end"]) &&
    isSavedName(domain) &&
    (reports === null || typeof reports === "boolean") &&
    isEnd(end, domain) &&
    (reports === null || (end as MtaSts["end"]).kind !== "notPublic")
  );
}

function policyRows(policy: Policy, t: Translate): FactRow[] {
  const { mode, maxAgeSeconds, leftOut, leftOutCount } = policy;
  const days = Math.floor(maxAgeSeconds / 86_400);
  const lifetime = fill(t("mtaSts.lifetimeValue"), { seconds: maxAgeSeconds, days });
  const rows = [
    factRow("mtaSts.mode", t(`mtaSts.${mode}`), t),
    factRow("mtaSts.lifetime", lifetime, t),
  ];
  if (leftOut.length > 0) {
    const more = leftOutCount - leftOut.length;
    const rest = more > 0 ? ` ${fill(t("value.andMore"), { count: more })}` : "";
    rows.push(factRow("mtaSts.leftOut", leftOut.join(", ") + rest, t));
  }
  return rows;
}

function fileProblemText(problem: FileProblem, t: Translate) {
  switch (problem.kind) {
    case "failed":
      return t(problem.key);
    case "status":
      return fill(t("mtaSts.fileStatus"), { status: problem.status });
    case "field":
      return fill(t("mtaSts.fileField"), { field: fields[problem.field] });
    case "notText":
      return t("mtaSts.fileNotText");
    case "tooLarge":
      return t("mtaSts.fileTooLarge");
  }
}

const recordProblemText = (problem: RecordProblem, t: Translate) =>
  problem.kind === "several"
    ? fill(t("mtaSts.several"), { count: problem.count })
    : t("mtaSts.unreadable");

/** What was found about the policy itself, or null when there is nothing to say about reports. */
function endRows({ domain, end }: MtaSts, t: Translate): FactRow[] | null {
  const file = () => factRow("mtaSts.file", `https://mta-sts.${domain}/.well-known/mta-sts.txt`, t);
  switch (end.kind) {
    case "policy":
      return [file(), ...policyRows(end.policy, t)];
    case "badFile":
      return [file(), factRow("mtaSts.problem", fileProblemText(end.problem, t), t)];
    case "badRecord":
      return [factRow("mtaSts.problem", recordProblemText(end.problem, t), t)];
    case "missing":
      return [];
    case "noAnswer":
    case "noMail":
    case "notPublic":
    case "shared":
      return null;
  }
}

export function mtaStsRows(found: MtaSts, t: Translate): FactRow[] {
  const { domain, reports, end } = found;
  if (end.kind === "notPublic") return [];
  const asked = factRow("mail.domain", domain, t);
  if (end.kind === "shared") return [asked, factRow("mail.suffix", end.suffix, t)];
  const rows = endRows(found, t);
  if (rows === null) return [asked];
  if (reports === null) return [asked, ...rows];
  const key = reports ? "mtaSts.reportsAsked" : "mtaSts.reportsNot";
  return [asked, ...rows, factRow("mtaSts.reports", t(key), t)];
}
