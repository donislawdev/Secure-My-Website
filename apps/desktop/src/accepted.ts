import type { Finding } from "./model.ts";
import type { ScanRun } from "./scan.ts";
import { fill, type Translate } from "./i18n.ts";

/**
 * A warning a team has accepted in its project: one check and its explanation, on one
 * page or every page, with a reason and an optional last day. The engine checks the
 * same rules when it reads or saves a project. These copies judge a scan on screen.
 */
export interface AcceptedWarning {
  check: string;
  detail: string;
  /** The page as a report names it. Absent covers every page of the project. */
  address?: string;
  reason: string;
  /** Written YYYY-MM-DD. The warning stays accepted through the end of this day in UTC. */
  lastDay?: string;
}

export const maxAcceptedWarnings = 100;
export const maxReasonChars = 500;

export type Verdict = "accepted" | "ended";

export interface Judgement {
  /** Zero-based, in project order. */
  index: number;
  accepted: AcceptedWarning;
  verdict: Verdict;
}

/** What the accepted warnings did in one scan. */
export interface AcceptedReview {
  warnings: number;
  accepted: number;
  ended: number[];
  /** Covered no warning on a page with a report. */
  unused: number[];
}

/** Control characters and characters that reorder the text around them. */
const unsafeInReason = /[\p{Cc}\u{202A}-\u{202E}\u{2066}-\u{2069}]/u;

/** One line of plain text, as the engine requires. Pass the trimmed text. */
export function validReason(reason: string): boolean {
  return reason.length > 0 && [...reason].length <= maxReasonChars && !unsafeInReason.test(reason);
}

/** A calendar day written YYYY-MM-DD, counted the way the engine counts it. */
export function validDate(text: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (!match) return false;
  const [year, month, day] = match.slice(1).map(Number) as [number, number, number];
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return days !== undefined && day >= 1 && day <= days;
}

/** Today in UTC, so the window and a CI runner agree on the same day. */
export function todayUtc(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

/** Dates written YYYY-MM-DD compare as text. */
export function hasEnded(accepted: AcceptedWarning, today: string): boolean {
  return accepted.lastDay !== undefined && today > accepted.lastDay;
}

function appliesTo(accepted: AcceptedWarning, page: string): boolean {
  return accepted.address === undefined || accepted.address === page;
}

function overlaps(a: AcceptedWarning, b: AcceptedWarning): boolean {
  return (
    a.check === b.check &&
    a.detail === b.detail &&
    (a.address === undefined || b.address === undefined || a.address === b.address)
  );
}

export function judge(
  list: readonly AcceptedWarning[],
  page: string,
  finding: Pick<Finding, "id" | "status" | "detailKey">,
  today: string,
): Judgement | null {
  if (finding.status !== "warning") return null;
  const index = list.findIndex(
    (accepted) =>
      accepted.check === finding.id &&
      accepted.detail === finding.detailKey &&
      appliesTo(accepted, page),
  );
  const accepted = list[index];
  if (!accepted) return null;
  return { index, accepted, verdict: hasEnded(accepted, today) ? "ended" : "accepted" };
}

export function reviewScan(
  list: readonly AcceptedWarning[],
  scan: ScanRun,
  today: string,
): AcceptedReview {
  const matched = new Set<number>();
  const checked = new Set<number>();
  const ended = new Set<number>();
  let warnings = 0;
  let accepted = 0;
  for (const entry of scan.entries) {
    if (!entry.report) continue;
    list.forEach((item, index) => {
      if (appliesTo(item, entry.address)) checked.add(index);
    });
    for (const finding of entry.report.findings) {
      if (finding.status !== "warning") continue;
      warnings += 1;
      const judgement = judge(list, entry.address, finding, today);
      if (!judgement) continue;
      matched.add(judgement.index);
      if (judgement.verdict === "accepted") accepted += 1;
      else ended.add(judgement.index);
    }
  }
  const order = (indices: Iterable<number>) => [...indices].sort((a, b) => a - b);
  return {
    warnings,
    accepted,
    ended: order(ended),
    unused: order([...checked].filter((index) => !matched.has(index))),
  };
}

/** Adds an accepted warning in place of any that covered the same warning. */
export function withAccepted(
  list: readonly AcceptedWarning[],
  added: AcceptedWarning,
): AcceptedWarning[] {
  return [...list.filter((item) => !overlaps(item, added)), added];
}

/** Whether adding `added` keeps the list within its limit, after it replaces overlaps. */
export function hasRoomFor(list: readonly AcceptedWarning[], added: AcceptedWarning): boolean {
  return list.filter((item) => !overlaps(item, added)).length < maxAcceptedWarnings;
}

/** The page an accepted warning names, or that it covers every page. */
export function acceptedScopeText(accepted: AcceptedWarning, t: Translate): string {
  return accepted.address ?? t("accepted.scopeEvery");
}

export function lastDayText(accepted: AcceptedWarning, t: Translate): string {
  return accepted.lastDay === undefined
    ? t("accepted.noLastDay")
    : fill(t("accepted.lastDay"), { lastDay: accepted.lastDay });
}

/** What the accept form holds before it is checked. */
export interface AcceptDraft {
  reason: string;
  /** "page" names the warning's page. "every" covers every page of the project. */
  scope: "page" | "every";
  /** YYYY-MM-DD, or empty for no last day. */
  lastDay: string;
  /** False while the date field holds a date that is not finished. */
  lastDayComplete: boolean;
}

/** Resource keys of what is wrong with a draft. */
export interface DraftErrors {
  reason?: string;
  lastDay?: string;
  limit?: string;
}

export type DraftResult = { item: AcceptedWarning } | { errors: DraftErrors };

/** The accepted warning a draft describes, or why it cannot be added yet. */
export function checkDraft(
  draft: AcceptDraft,
  finding: Pick<Finding, "id" | "detailKey">,
  page: string,
  list: readonly AcceptedWarning[],
  today: string,
): DraftResult {
  const reason = draft.reason.trim();
  const item: AcceptedWarning = { check: finding.id, detail: finding.detailKey, reason };
  if (draft.scope === "page") item.address = page;
  if (draft.lastDay !== "") item.lastDay = draft.lastDay;
  const errors: DraftErrors = {};
  if (!validReason(reason)) errors.reason = "accepted.reasonMissing";
  if (!draft.lastDayComplete || (draft.lastDay !== "" && !validDate(draft.lastDay))) {
    errors.lastDay = "accepted.lastDayInvalid";
  } else if (draft.lastDay !== "" && draft.lastDay < today) {
    errors.lastDay = "accepted.lastDayPast";
  }
  if (!hasRoomFor(list, item)) errors.limit = "accepted.limit";
  return Object.keys(errors).length > 0 ? { errors } : { item };
}

const isText = (value: unknown) => typeof value === "string";
const isOptionalText = (value: unknown) => value === undefined || typeof value === "string";

/** The shape the engine writes. Its values were checked when the project was read. */
export function isAcceptedList(value: unknown): value is AcceptedWarning[] {
  return (
    Array.isArray(value) &&
    value.length <= maxAcceptedWarnings &&
    value.every((item: unknown) => {
      if (typeof item !== "object" || item === null || Array.isArray(item)) return false;
      const record = item as Record<string, unknown>;
      return (
        Object.keys(record).every((key) =>
          ["check", "detail", "address", "reason", "lastDay"].includes(key),
        ) &&
        isText(record.check) &&
        isText(record.detail) &&
        isText(record.reason) &&
        isOptionalText(record.address) &&
        isOptionalText(record.lastDay)
      );
    })
  );
}
