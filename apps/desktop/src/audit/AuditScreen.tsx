import { ChecksPanel } from "./ChecksPanel";
import { ComparisonView } from "./ComparisonView";
import { ExportPanel } from "./ExportPanel";
import { InspectPanel } from "./InspectPanel";
import { ResultHeader } from "./ResultHeader";
import { EmptyResult, EntryFailurePanel, FailedResult, WaitingResult } from "./ResultStates";
import { ScanOverview } from "./ScanOverview";
import { useReveal } from "./useReveal";
import type { useAudit } from "../useAudit";
import type { useProjectFile } from "../useProjectFile";
import { finalOrigin } from "../scan.ts";
import { fill, type Language, type Translate } from "../i18n.ts";
import "./result.css";

/**
 * The inspection screen: the request at the top, then exactly one of the
 * result states below it.
 */
export function AuditScreen({
  audit,
  project,
  language,
  exporting,
  onExportBusy,
  t,
}: {
  audit: ReturnType<typeof useAudit>;
  project: ReturnType<typeof useProjectFile>;
  language: Language;
  exporting: boolean;
  onExportBusy: (busy: boolean) => void;
  t: Translate;
}) {
  const { busy, error, scan, comparison, imported } = audit;
  const reveal = useReveal(audit.resultId);
  const total = scan?.entries.length ?? 0;
  const entry = scan?.entries[audit.selected];
  const heading =
    total > 1 ? fill(t("scan.entry"), { position: audit.selected + 1, total }) : undefined;
  return (
    <>
      <InspectPanel audit={audit} project={project} locked={exporting} t={t} />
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
          className="result-stack result-stack--revealed"
          key={audit.resultId}
          ref={reveal}
          tabIndex={-1}
          aria-label={t("app.results")}
        >
          {total > 1 && (
            <ScanOverview scan={scan} selected={audit.selected} onSelect={audit.select} t={t} />
          )}
          {entry.report ? (
            <>
              <ResultHeader
                address={entry.address}
                heading={heading}
                finalOrigin={finalOrigin(entry)}
                report={entry.report}
                imported={imported}
                t={t}
              />
              <ChecksPanel
                key={audit.selected}
                findings={entry.report.findings}
                settings={entry.report.settings}
                filter={audit.statusFilter}
                onFilter={audit.setStatusFilter}
                t={t}
              />
            </>
          ) : (
            <EntryFailurePanel
              address={entry.address}
              heading={heading}
              failure={entry.failure}
              t={t}
            />
          )}
          {!imported && (
            <ExportPanel
              language={language}
              bearer={scan.authentication === "bearer"}
              addresses={total}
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
