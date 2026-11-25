import { ChecksPanel } from "./ChecksPanel";
import { ComparisonView } from "./ComparisonView";
import { ExportPanel } from "./ExportPanel";
import { InspectPanel } from "./InspectPanel";
import { ResultHeader } from "./ResultHeader";
import { EmptyResult, FailedResult, WaitingResult } from "./ResultStates";
import { useReveal } from "./useReveal";
import type { useAudit } from "../useAudit";
import type { Language, Translate } from "../i18n.ts";
import "./result.css";

/**
 * The inspection screen: the request at the top, then exactly one of the
 * result states below it.
 */
export function AuditScreen({
  audit,
  language,
  exporting,
  onExportBusy,
  t,
}: {
  audit: ReturnType<typeof useAudit>;
  language: Language;
  exporting: boolean;
  onExportBusy: (busy: boolean) => void;
  t: Translate;
}) {
  const { busy, error, report, comparison, imported } = audit;
  const reveal = useReveal(audit.resultId);
  return (
    <>
      <InspectPanel audit={audit} locked={exporting} t={t} />
      {busy && <WaitingResult opening={audit.opening} t={t} />}
      {error && !busy && <FailedResult error={error} probeKey={audit.initialProbeKey} t={t} />}
      {comparison && !busy ? (
        <ComparisonView
          result={comparison}
          sides={audit.comparisonSides}
          onBack={audit.closeComparison}
          t={t}
        />
      ) : report && !busy ? (
        <div
          className="result-stack result-stack--revealed"
          key={audit.resultId}
          ref={reveal}
          tabIndex={-1}
          aria-label={t("app.results")}
        >
          <ResultHeader report={report} imported={imported} t={t} />
          <ChecksPanel
            findings={report.findings}
            settings={report.settings ?? null}
            filter={audit.statusFilter}
            onFilter={audit.setStatusFilter}
            t={t}
          />
          {!imported && (
            <ExportPanel
              language={language}
              bearer={report.authentication === "bearer"}
              disabled={busy}
              onBusyChange={onExportBusy}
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
