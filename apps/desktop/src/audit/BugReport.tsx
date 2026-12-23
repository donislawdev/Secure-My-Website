import { useEffect, useRef, useState } from "react";
import { ActionRow } from "../ui/ActionRow";
import { Button } from "../ui/Button";
import { CopyField } from "../ui/Form";
import { StatusLine } from "../ui/StatusLine";
import { Help } from "./Help";
import {
  copyBugReport,
  type BugReports,
  type CopyOutcome,
  type WriteBugReport,
} from "../bugReport.ts";
import type { Translate } from "../i18n.ts";

/**
 * Copies one problem as a text for a ticket. The text is asked for as soon as the row
 * opens, because some systems let a window write to the clipboard only at the moment
 * of the click.
 */
export function BugReport({
  check,
  reports: { entry, write },
  t,
}: Readonly<{ check: string; reports: BugReports; t: Translate }>) {
  const written = useRef<Promise<string> | null>(null);
  const [last, setLast] = useState<{ write: WriteBugReport; outcome: CopyOutcome } | null>(null);
  useEffect(() => {
    const report = write(entry, check);
    // A failure is told after the click, not before anybody asked for the text.
    report.catch(() => {});
    written.current = report;
  }, [write, entry, check]);

  async function copy() {
    if (!written.current) return;
    const clipboard: Clipboard | undefined = navigator.clipboard;
    const outcome = await copyBugReport(written.current, clipboard?.writeText.bind(clipboard));
    setLast({ write, outcome });
  }
  // In another language it is another text, which nobody copied yet.
  const outcome = last?.write === write ? last.outcome : null;
  return <BugReportView outcome={outcome} onCopy={() => void copy()} t={t} />;
}

/** The button, what it does, and what pressing it ended with. */
export function BugReportView({
  outcome,
  onCopy,
  t,
}: Readonly<{ outcome: CopyOutcome | null; onCopy: () => void; t: Translate }>) {
  return (
    <section className="check__section">
      <ActionRow>
        <span className="check__heading-row">
          <Button icon="copy" onClick={onCopy}>
            {t("bugReport.copy")}
          </Button>
          <Help t={t}>{t("bugReport.help")}</Help>
        </span>
        {outcome?.kind === "copied" && <StatusLine>{t("bugReport.copied")}</StatusLine>}
        {outcome?.kind === "byHand" && <StatusLine error>{t("bugReport.byHand")}</StatusLine>}
        {outcome?.kind === "failed" && <StatusLine error>{t("error.bugReport")}</StatusLine>}
      </ActionRow>
      {outcome?.kind === "byHand" && <CopyField label={t("bugReport.text")} text={outcome.text} />}
    </section>
  );
}
