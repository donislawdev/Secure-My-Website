import type { ComponentProps } from "react";
import { ComparisonView } from "./ComparisonView";
import { InspectPanel } from "./InspectPanel";
import { PageFinder } from "./PageFinder";
import { ResultActions } from "./ResultActions";
import { EmptyResult, FailedResult, WaitingResult } from "./ResultStates";
import { ScanResult } from "./ScanResult";
import { useReveal } from "./useReveal";
import { StatusLine } from "../ui/StatusLine";
import { useBugReports } from "../useBugReports";
import { useReportExport } from "../useReportExport";
import type { Audit } from "../useAudit";
import type { ProjectFile } from "../useProjectFile";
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
}: Readonly<{
  audit: Audit;
  project: ProjectFile;
  accepted: AcceptedWarningsState;
  pages: PageSearch;
  language: Language;
  exporting: boolean;
  onExportBusy: (busy: boolean) => void;
  t: Translate;
}>) {
  const { busy, run } = audit;
  const { scan, imported, id: resultId } = audit.result;
  const exporter = useReportExport(language, onExportBusy, resultId);
  const writeBugReport = useBugReports(language);
  const reveal = useReveal(resultId);
  const revealPages = useReveal(pages.revealId);
  const revealForm = useReveal(audit.form.revealId);
  const disabled = busy || project.busy || exporting;
  // Accepted warnings judge only a scan run from this form. A report from a file may
  // come from another project.
  const today = todayUtc();
  const judged = scan && !imported ? scan : null;
  const unused = judged ? reviewScan(accepted.list, judged, today).unused : [];
  return (
    <>
      <div className="revealed" ref={revealForm} tabIndex={-1}>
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
      </div>
      {pages.open && (
        <div className="revealed" ref={revealPages} tabIndex={-1}>
          <PageFinder pages={pages} disabled={disabled} t={t} />
        </div>
      )}
      {run.kind !== "idle" ? (
        <WaitingResult run={run} onStop={audit.stop} t={t} />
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
          writeBugReport={writeBugReport}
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
  writeBugReport,
  exporter,
  disabled,
  reveal,
  onCompare,
  t,
}: Readonly<{
  audit: Audit;
  accepting: ComponentProps<typeof ScanResult>["accepting"];
  writeBugReport: ReturnType<typeof useBugReports>;
  exporter: ReturnType<typeof useReportExport>;
  disabled: boolean;
  reveal: ReturnType<typeof useReveal>;
  onCompare: () => void;
  t: Translate;
}>) {
  const { failure, form, result } = audit;
  const { scan, comparison, imported } = result;
  if (!failure && !comparison && !scan) return <EmptyResult t={t} />;
  return (
    <>
      {failure && (
        <FailedResult
          error={failure.key}
          position={form.invalidPosition}
          probeKey={failure.probeKey}
          t={t}
        />
      )}
      {comparison ? (
        <ComparisonView
          result={comparison}
          sides={result.comparisonSides}
          onBack={result.closeComparison}
          t={t}
        />
      ) : (
        scan && (
          <div
            className="result-stack revealed"
            key={result.id}
            ref={reveal}
            tabIndex={-1}
            aria-label={t("app.results")}
          >
            <ScanResult
              scan={scan}
              selected={result.selected}
              imported={imported}
              accepting={accepting}
              writeBugReport={writeBugReport}
              actions={
                <ResultActions
                  imported={imported}
                  compareLabel={t(comparisonText[result.comparisonSides].action)}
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
              onSelect={result.select}
              onReplaceAddress={disabled ? undefined : form.replaceAddress}
              t={t}
            />
          </div>
        )
      )}
    </>
  );
}
