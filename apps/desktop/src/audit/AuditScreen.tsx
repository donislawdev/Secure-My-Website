import type { ComponentProps } from "react";
import { ComparisonView } from "./ComparisonView";
import { InspectPanel } from "./InspectPanel";
import { PageFinder } from "./PageFinder";
import { ResultActions } from "./ResultActions";
import { EmptyResult, FailedResult, WaitingResult } from "./ResultStates";
import { ScanResult } from "./ScanResult";
import { useReveal } from "./useReveal";
import { StatusLine } from "../ui/StatusLine";
import { useReportExport } from "../useReportExport";
import type { useAudit } from "../useAudit";
import type { useProjectFile } from "../useProjectFile";
import type { AcceptedWarningsState } from "../useAcceptedWarnings";
import type { PageSearch } from "../usePageSearch";
import { reviewScan, todayUtc } from "../accepted.ts";
import { comparisonText } from "../comparisonSides.ts";
import type { Language, Translate } from "../i18n.ts";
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
  const { busy, scan, imported } = audit;
  const exporter = useReportExport(language, onExportBusy, audit.resultId);
  const reveal = useReveal(audit.resultId);
  const revealPages = useReveal(pages.revealId);
  const disabled = busy || project.busy || exporting;
  // Accepted warnings judge only a scan run from this form. A report from a file may
  // come from another project.
  const today = todayUtc();
  const judged = scan && !imported ? scan : null;
  const unused = judged ? reviewScan(accepted.list, judged, today).unused : [];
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
        onOpenOwnPaths={() => void audit.openOwnPaths(language)}
        t={t}
      />
      {pages.open && (
        <div className="revealed" ref={revealPages} tabIndex={-1}>
          <PageFinder pages={pages} disabled={disabled} t={t} />
        </div>
      )}
      {busy ? (
        <WaitingResult
          opening={audit.opening}
          progress={audit.progress}
          startedAt={audit.startedAt}
          stopping={audit.stopping}
          onStop={audit.stop}
          t={t}
        />
      ) : (
        <Outcome
          audit={audit}
          accepting={
            judged
              ? {
                  today,
                  list: accepted.list,
                  disabled,
                  onAdd: accepted.add,
                  onRemove: accepted.remove,
                }
              : undefined
          }
          exporter={exporter}
          disabled={disabled || pages.busy}
          reveal={reveal}
          onCompare={() => void audit.openReport(language, "compare")}
          t={t}
        />
      )}
    </>
  );
}

/** What the last action ended with: an error, a comparison, a scan, or nothing yet. */
function Outcome({
  audit,
  accepting,
  exporter,
  disabled,
  reveal,
  onCompare,
  t,
}: {
  audit: ReturnType<typeof useAudit>;
  accepting: ComponentProps<typeof ScanResult>["accepting"];
  exporter: ReturnType<typeof useReportExport>;
  disabled: boolean;
  reveal: ReturnType<typeof useReveal>;
  onCompare: () => void;
  t: Translate;
}) {
  const { error, scan, comparison, imported } = audit;
  if (!error && !comparison && !scan) return <EmptyResult t={t} />;
  return (
    <>
      {error && (
        <FailedResult
          error={error}
          position={audit.errorPosition}
          probeKey={audit.initialProbeKey}
          t={t}
        />
      )}
      {comparison ? (
        <ComparisonView
          result={comparison}
          sides={audit.comparisonSides}
          onBack={audit.closeComparison}
          t={t}
        />
      ) : (
        scan && (
          <div
            className="result-stack revealed"
            key={audit.resultId}
            ref={reveal}
            tabIndex={-1}
            aria-label={t("app.results")}
          >
            <ScanResult
              scan={scan}
              selected={audit.selected}
              imported={imported}
              accepting={accepting}
              actions={
                <ResultActions
                  imported={imported}
                  compareLabel={t(comparisonText[audit.comparisonSides].action)}
                  bearer={scan.authentication === "bearer"}
                  addresses={scan.entries.length}
                  exporter={exporter}
                  disabled={disabled}
                  onCompare={onCompare}
                  t={t}
                />
              }
              status={
                exporter.message && (
                  <StatusLine error={exporter.error}>{t(exporter.message)}</StatusLine>
                )
              }
              onSelect={audit.select}
              t={t}
            />
          </div>
        )
      )}
    </>
  );
}
