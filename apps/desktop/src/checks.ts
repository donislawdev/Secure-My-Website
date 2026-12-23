import file from "../../../resources/checks.json" with { type: "json" };

/*
 * What is settled about each check and each of its results before any site is asked:
 * the order of the checks, the note under what a check saw, and for every result how
 * serious it is and what its setting is called. The engine reads the same file
 * (crates/header-audit/src/checks.rs), so a new check or result is described once.
 */

const states = [
  "present",
  "absent",
  "invalid",
  "skipped",
  "unknown",
  "observed",
  "off",
  /** Read from the settings of the report, because the result alone does not tell. */
  "fromSettings",
] as const;
export type ResultState = (typeof states)[number];

interface CheckNote {
  text: string;
  /** Always, or only when the check has evidence to show. */
  when: "always" | "evidence";
}

export interface CheckResult {
  /** The check that gives the result, or undefined when several do. */
  check: string | undefined;
  weight: number;
  state: ResultState;
  /** Whether the result says something about the site, not that it could not be judged. */
  judged: boolean;
}

function isState(value: string): value is ResultState {
  return (states as readonly string[]).includes(value);
}

function isNote(note: { text: string; when: string }): note is CheckNote {
  return note.when === "always" || note.when === "evidence";
}

type SavedResults = Record<string, { weight: number; state: string } | undefined>;

const results = new Map<string, CheckResult>();
function describe(check: string | undefined, saved: SavedResults) {
  for (const [detailKey, result] of Object.entries(saved)) {
    if (!result || !isState(result.state) || results.has(detailKey))
      throw new Error(`checks.json must describe ${detailKey} once, with a known state`);
    const judged = check !== undefined && !file.notJudged.includes(result.state);
    results.set(detailKey, { check, weight: result.weight, state: result.state, judged });
  }
}
for (const check of file.checks) describe(check.id, check.results);
describe(undefined, file.shared);

const notes = new Map<string, CheckNote>();
for (const { id, note } of file.checks) {
  if (!note) continue;
  if (!isNote(note)) throw new Error(`checks.json must say when the note of ${id} is shown`);
  notes.set(id, note);
}

/** Every check of an audit, in the order the audit reports them. */
export const checkIds: readonly string[] = file.checks.map((check) => check.id);

/** What is known about a result, or undefined for a result the program never gives. */
export function resultOf(detailKey: string): CheckResult | undefined {
  return results.get(detailKey);
}

/** How serious a result is. Within a status, heavier results come first. */
export function weightOf(detailKey: string): number {
  return results.get(detailKey)?.weight ?? 0;
}

/** A warning at least this heavy makes the summary say protections are missing. */
export const seriousWeight: number = file.serious;

/** At most this many warnings are suggested to start with. */
export const startWithCount: number = file.startWith;

/** The note under what a check saw. `rows` is how much it saw. */
export function evidenceNote(id: string, rows: number): string | undefined {
  const note = notes.get(id);
  return note && (rows > 0 || note.when === "always") ? note.text : undefined;
}
