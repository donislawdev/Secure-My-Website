import marks from "../../../../resources/status-marks.json" with { type: "json" };
import weightFile from "../../../../resources/finding-weights.json" with { type: "json" };
import { statuses, type Finding, type FindingStatus } from "../model.ts";

/**
 * How each status is drawn: a text glyph, and an SVG shape on a 16-unit grid.
 * The window, the HTML and Markdown reports and the CLI read the same resource,
 * so a status looks and sorts the same on every surface. A status that asks for
 * action is a problem or a setting worth a look, so its results say what to do. A
 * folded status needs nothing from the reader, so its results wait in one closed
 * group at the end.
 */
export interface StatusMark {
  status: FindingStatus;
  asksForAction: boolean;
  text: string;
  filled: boolean;
  folded: boolean;
  body: string;
  mark: string;
}

function isStatus(value: string): value is FindingStatus {
  return (statuses as readonly string[]).includes(value);
}

const loaded: StatusMark[] = marks.map((entry) => {
  if (!isStatus(entry.status)) throw new Error(`unknown status in status-marks.json`);
  return {
    ...entry,
    status: entry.status,
    asksForAction: entry.asksForAction ?? false,
    folded: entry.folded ?? false,
  };
});
if (new Set(loaded.map((m) => m.status)).size !== statuses.length)
  throw new Error("status-marks.json must list every status once");
if (loaded.some((m, index) => !m.folded && loaded.slice(0, index).some((before) => before.folded)))
  throw new Error("status-marks.json must list the folded statuses last");
if (loaded.some((m) => m.folded && m.asksForAction))
  throw new Error("status-marks.json must not let a folded status ask for action");

export const statusMarks: ReadonlyMap<FindingStatus, StatusMark> = new Map(
  loaded.map((m) => [m.status, m]),
);

/** Whether results with this status say what to do. */
export function asksForAction(status: FindingStatus): boolean {
  return statusMarks.get(status)?.asksForAction ?? false;
}

/** Statuses in the order a reader acts on them: problems first, no result last. */
export const statusPriority: readonly FindingStatus[] = loaded.map((m) => m.status);

/**
 * A group of a list of results: one status that asks something of the reader, or
 * all the folded statuses together, which start closed.
 */
export interface StatusGroup {
  key: FindingStatus | "folded";
  statuses: readonly FindingStatus[];
  folded: boolean;
}

export const statusGroups: readonly StatusGroup[] = [
  ...loaded
    .filter((m) => !m.folded)
    .map((m) => ({ key: m.status, statuses: [m.status], folded: false })),
  { key: "folded", statuses: loaded.filter((m) => m.folded).map((m) => m.status), folded: true },
];

/** The words for a group: its status, or what the folded group has in common. */
export function groupLabelKey(group: StatusGroup): string {
  return group.folded ? "checks.folded" : `status.${group.key}`;
}

/**
 * The groups that hold a result, with how many each holds, in list order. A line
 * that sums up a report counts these, like the counters above its checks.
 */
export function presentGroups(
  findings: readonly Pick<Finding, "status">[],
): { group: StatusGroup; count: number }[] {
  return statusGroups
    .map((group) => ({
      group,
      count: findings.filter((f) => group.statuses.includes(f.status)).length,
    }))
    .filter(({ count }) => count > 0);
}

/*
 * How serious each result is, read from the same resource as the Rust reports
 * (render/summary.rs), so every surface orders problems the same way.
 */
const weightByDetail = new Map<string, number>();
for (const [weight, keys] of Object.entries(weightFile.weights)) {
  if (!/^\d+$/.test(weight)) throw new Error("finding-weights.json weights must be whole numbers");
  for (const key of keys) {
    if (weightByDetail.has(key)) throw new Error("finding-weights.json must list each result once");
    weightByDetail.set(key, Number(weight));
  }
}

/** How serious a result is. Within a status, heavier results come first. */
export function weightOf(detailKey: string): number {
  return weightByDetail.get(detailKey) ?? 0;
}

/** A warning at least this heavy makes the summary say protections are missing. */
export const seriousWeight: number = weightFile.serious;

/** At most this many warnings are suggested to start with. */
export const startWithCount: number = weightFile.startWith;

/**
 * Findings sorted by status priority, the most serious first within a status. The
 * audit's own order breaks ties, so it stays stable.
 */
export function byPriority(findings: readonly Finding[]): Finding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort(
      (a, b) =>
        statusPriority.indexOf(a.finding.status) - statusPriority.indexOf(b.finding.status) ||
        weightOf(b.finding.detailKey) - weightOf(a.finding.detailKey) ||
        a.index - b.index,
    )
    .map(({ finding }) => finding);
}
