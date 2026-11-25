import marks from "../../../../resources/status-marks.json" with { type: "json" };
import { statuses, type Finding, type FindingStatus } from "../model.ts";

/**
 * How each status is drawn: a text glyph, and an SVG shape on a 16-unit grid.
 * The window, the HTML and Markdown reports and the CLI read the same resource,
 * so a status looks and sorts the same on every surface.
 */
export interface StatusMark {
  status: FindingStatus;
  text: string;
  filled: boolean;
  body: string;
  mark: string;
}

function isStatus(value: string): value is FindingStatus {
  return (statuses as readonly string[]).includes(value);
}

const loaded: StatusMark[] = marks.map((entry) => {
  if (!isStatus(entry.status)) throw new Error(`unknown status in status-marks.json`);
  return { ...entry, status: entry.status };
});
if (new Set(loaded.map((m) => m.status)).size !== statuses.length)
  throw new Error("status-marks.json must list every status once");

export const statusMarks: ReadonlyMap<FindingStatus, StatusMark> = new Map(
  loaded.map((m) => [m.status, m]),
);

/** Statuses in the order a reader acts on them: problems first, no result last. */
export const statusPriority: readonly FindingStatus[] = loaded.map((m) => m.status);

/** Findings sorted by status priority. The audit's own order breaks ties, so it stays stable. */
export function byPriority(findings: readonly Finding[]): Finding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort(
      (a, b) =>
        statusPriority.indexOf(a.finding.status) - statusPriority.indexOf(b.finding.status) ||
        a.index - b.index,
    )
    .map(({ finding }) => finding);
}
