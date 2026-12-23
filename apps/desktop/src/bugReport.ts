/**
 * Writes what a check found at one address of the scan on screen as a bug report. The
 * engine writes it, so the window and the command line give the same text.
 */
export type WriteBugReport = (entry: number, check: string) => Promise<string>;

/** The bug reports of one address on screen, by its place in the scan. */
export interface BugReports {
  entry: number;
  write: WriteBugReport;
}

/** What pressing the button ended with. */
export type CopyOutcome =
  | { kind: "copied" }
  /** The clipboard refused, so the text is shown to be copied by hand. */
  | { kind: "byHand"; text: string }
  | { kind: "failed" };

/**
 * Puts a bug report on the clipboard. `copy` is absent where the system gives the
 * window no clipboard.
 */
export async function copyBugReport(
  report: Promise<string>,
  copy: ((text: string) => Promise<void>) | undefined,
): Promise<CopyOutcome> {
  let text: string;
  try {
    text = await report;
  } catch {
    return { kind: "failed" };
  }
  if (!copy) return { kind: "byHand", text };
  try {
    await copy(text);
    return { kind: "copied" };
  } catch {
    return { kind: "byHand", text };
  }
}
