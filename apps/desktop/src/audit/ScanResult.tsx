import type { ReactNode } from "react";
import type { Acceptance } from "./AcceptedSection";
import { EntryResult } from "./EntryResult";
import { EntryFailurePanel } from "./ResultStates";
import { ScanDifferences } from "./ScanDifferences";
import { ScanOverview } from "./ScanOverview";
import type { WriteBugReport } from "../bugReport.ts";
import { finalOrigin, type ScanRun } from "../scan.ts";
import { fill, type Translate } from "../i18n.ts";

/**
 * A scan: the list of its addresses when there are several, then the result of the
 * selected one. What can be done with the result goes into the header of the first
 * section: the list of addresses, or the address itself in a scan of one.
 */
export function ScanResult({
  scan,
  selected,
  imported,
  accepting,
  writeBugReport,
  actions,
  status,
  onSelect,
  onReplaceAddress,
  t,
}: Readonly<{
  scan: ScanRun;
  selected: number;
  imported: boolean;
  /** How warnings are accepted, absent for a result that cannot be judged here. */
  accepting: Omit<Acceptance, "page" | "several"> | undefined;
  /** Absent where there is no engine to write one. */
  writeBugReport?: WriteBugReport | undefined;
  actions: ReactNode;
  status: ReactNode;
  onSelect: (index: number) => void;
  /** Puts an address in the form in place of another one, absent while the form is locked. */
  onReplaceAddress: ((old: string, url: string) => void) | undefined;
  t: Translate;
}>) {
  const entry = scan.entries[selected];
  if (!entry) return null;
  const total = scan.entries.length;
  const several = total > 1;
  const header = {
    address: entry.address,
    heading: several ? fill(t("scan.entry"), { position: selected + 1, total }) : undefined,
    actions: several ? undefined : actions,
    status: several ? undefined : status,
  };
  return (
    <>
      {several && (
        <>
          <ScanOverview
            scan={scan}
            selected={selected}
            actions={actions}
            status={status}
            onSelect={onSelect}
            t={t}
          />
          <ScanDifferences scan={scan} t={t} />
        </>
      )}
      {entry.report ? (
        <EntryResult
          key={selected}
          header={{ ...header, finalOrigin: finalOrigin(entry), imported, onReplaceAddress }}
          report={entry.report}
          acceptance={accepting && { ...accepting, page: entry.address, several }}
          bugReports={writeBugReport && { entry: selected, write: writeBugReport }}
          t={t}
        />
      ) : (
        <EntryFailurePanel {...header} failure={entry.failure} t={t} />
      )}
    </>
  );
}
