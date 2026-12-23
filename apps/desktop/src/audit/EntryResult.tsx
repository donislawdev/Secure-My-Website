import type { ComponentProps } from "react";
import { ChecksPanel } from "./ChecksPanel";
import { ResultHeader } from "./ResultHeader";
import { useOpenRows } from "./CheckList";
import type { Acceptance } from "./AcceptedSection";
import type { BugReports } from "../bugReport.ts";
import type { Report } from "../model.ts";
import type { Translate } from "../i18n.ts";

/**
 * The result for one address: what the audit concluded, then every check. The
 * summary opens checks in the list, so both share which rows are open. Keyed by
 * the address shown, so another address starts with every row closed.
 */
export function EntryResult({
  header,
  report,
  acceptance,
  bugReports,
  t,
}: Readonly<{
  header: Omit<ComponentProps<typeof ResultHeader>, "report" | "acceptance" | "onOpen" | "t">;
  report: Report;
  acceptance?: Acceptance | undefined;
  bugReports?: BugReports | undefined;
  t: Translate;
}>) {
  const rows = useOpenRows();
  return (
    <>
      <ResultHeader
        {...header}
        report={report}
        acceptance={acceptance}
        onOpen={rows.reveal}
        t={t}
      />
      <ChecksPanel
        findings={report.findings}
        settings={report.settings}
        rows={rows}
        acceptance={acceptance}
        bugReports={bugReports}
        t={t}
      />
    </>
  );
}
