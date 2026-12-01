import { ChecksPanel } from "./ChecksPanel";
import { ComparisonView } from "./ComparisonView";
import { InspectPanel } from "./InspectPanel";
import { PageFinder } from "./PageFinder";
import { ResultActions } from "./ResultActions";
import { ResultHeader } from "./ResultHeader";
import { EmptyResult, EntryFailurePanel, FailedResult, WaitingResult } from "./ResultStates";
import { ScanOverview } from "./ScanOverview";
import { useReveal } from "./useReveal";
import { StatusLine } from "../ui/StatusLine";
import { useReportExport } from "../useReportExport";
import type { useAudit } from "../useAudit";
import type { useProjectFile } from "../useProjectFile";
import type { AcceptedWarningsState } from "../useAcceptedWarnings";
import type { PageSearch } from "../usePageSearch";
import type { Acceptance } from "./AcceptedSection";
import { reviewScan, todayUtc } from "../accepted.ts";
import { finalOrigin } from "../scan.ts";
import { comparisonText } from "../comparisonSides.ts";
import { fill, type Language, type Translate } from "../i18n.ts";
import "./result.css";

/**
 * The inspection screen: the request at the top, then exactly one of the
 * result states below it.
 */
export function AuditScreen({
  audit,
  project,
  accepted,
  pages,
  language,
  exporting,
  onExportBusy,
  t,
}: {
  audit: ReturnType<typeof useAudit>;
  project: ReturnType<typeof useProjectFile>;
  accepted: AcceptedWarningsState;
  pages: PageSearch;
  language: Language;
  exporting: boolean;
  onExportBusy: (busy: boolean) => void;
  t: Translate;
}) {
  const { busy, error, scan, comparison, imported } = audit;
  const exporter = useReportExport(language, onExportBusy, audit.resultId);
  const reveal = useReveal(audit.resultId);
  const revealPages = useReveal(pages.revealId);
  const total = scan?.entries.length ?? 0;
  const entry = scan?.entries[audit.selected];
  const heading =
    total > 1 ? fill(t("scan.entry"), { position: audit.selected + 1, total }) : undefined;
  // Accepted warnings judge only a scan run from this form. A report from a file may
  // come from another project.
  const today = todayUtc();
  const judged = scan && !imported ? scan : null;
  const acceptance: Acceptance | undefined =
    judged && entry
      ? {
          page: entry.address,
          several: total > 1,
          today,
          list: accepted.list,
          disabled: busy || project.busy || exporting,
          onAdd: accepted.add,
          onRemove: accepted.remove,
        }
      : undefined;
  const unused = judged ? reviewScan(accepted.list, judged, today).unused : [];
  // What can be done with the result goes into the header of its first section: the
  // list of addresses in a scan of several, the address itself in a scan of one.
  const resultActions = scan && (
    <ResultActions
      imported={imported}
      compareLabel={t(comparisonText[audit.comparisonSides].action)}
      bearer={scan.authentication === "bearer"}
      addresses={total}
      exporter={exporter}
      disabled={busy || project.busy || exporting || pages.busy}
      onCompare={() => void audit.openReport(language, "compare")}
      t={t}
    />
  );
  const exportStatus = exporter.message && (
    <StatusLine error={exporter.error}>{t(exporter.message)}</StatusLine>
  );
  const several = total > 1;
  return (
    <>
      <InspectPanel
        audit={audit}
        project={project}
        accepted={accepted}
        pages={pages}
        today={today}
        unused={unused}
        locked={exporting || pages.busy}
        t={t}
      />
      {pages.open && (
        <div className="revealed" ref={revealPages} tabIndex={-1}>
          <PageFinder pages={pages} disabled={busy || project.busy || exporting} t={t} />
        </div>
      )}
      {busy && (
        <WaitingResult
          opening={audit.opening}
          progress={audit.progress}
          stopping={audit.stopping}
          onStop={audit.stop}
          t={t}
        />
      )}
      {error && !busy && (
        <FailedResult
          error={error}
          position={audit.errorPosition}
          probeKey={audit.initialProbeKey}
          t={t}
        />
      )}
      {comparison && !busy ? (
        <ComparisonView
          result={comparison}
          sides={audit.comparisonSides}
          onBack={audit.closeComparison}
          t={t}
        />
      ) : scan && entry && !busy ? (
        <div
          className="result-stack revealed"
          key={audit.resultId}
          ref={reveal}
          tabIndex={-1}
          aria-label={t("app.results")}
        >
          {several && (
            <ScanOverview
              scan={scan}
              selected={audit.selected}
              actions={resultActions}
              status={exportStatus}
              onSelect={audit.select}
              t={t}
            />
          )}
          {entry.report ? (
            <>
              <ResultHeader
                address={entry.address}
                heading={heading}
                finalOrigin={finalOrigin(entry)}
                report={entry.report}
                imported={imported}
                actions={several ? undefined : resultActions}
                status={several ? undefined : exportStatus}
                t={t}
              />
              <ChecksPanel
                key={audit.selected}
                findings={entry.report.findings}
                settings={entry.report.settings}
                filter={audit.statusFilter}
                onFilter={audit.setStatusFilter}
                acceptance={acceptance}
                t={t}
              />
            </>
          ) : (
            <EntryFailurePanel
              address={entry.address}
              heading={heading}
              failure={entry.failure}
              actions={several ? undefined : resultActions}
              status={several ? undefined : exportStatus}
              t={t}
            />
          )}
        </div>
      ) : (
        !busy && !error && <EmptyResult t={t} />
      )}
    </>
  );
}
