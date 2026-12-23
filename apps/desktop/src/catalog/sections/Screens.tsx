import { useState } from "react";
import { Scene, type CatalogProps } from "../Frame";
import { acceptedStates } from "../samples/accepted.ts";
import { auditComparison, comparison, scanComparison } from "../samples/comparisons.ts";
import { liveReport, movedReport, savedReport, scanOf, severalScan } from "../samples/reports.ts";
import { formScreens, waitingScreens, type Screen } from "../samples/screens.ts";
import {
  acceptedState,
  auditState,
  noop,
  pagesState,
  projectState,
  rowsOf,
} from "../samples/window.ts";
import { AuditScreen } from "../../audit/AuditScreen";
import { ComparisonView } from "../../audit/ComparisonView";
import { AboutScreen } from "../../shell/AboutScreen";
import type { AcceptedWarning } from "../../accepted.ts";
import type { ScanRun } from "../../scan.ts";
import { useAcceptedWarnings } from "../../useAcceptedWarnings.ts";

/** The inspection screen in each of the given states. */
function InspectionScreens({
  screens,
  t,
  language,
}: Readonly<CatalogProps & { screens: readonly Screen[] }>) {
  return screens.map((screen) => (
    <Scene key={screen.name} name={screen.name} t={t} language={language}>
      <AuditScreen
        pages={screen.pages ?? pagesState()}
        accepted={acceptedState()}
        project={screen.project ?? projectState()}
        audit={screen.audit}
        language={language}
        exporting={false}
        onExportBusy={noop}
        t={t}
      />
    </Scene>
  ));
}

/** A result whose addresses can be chosen and whose warnings can be accepted. */
function InteractiveResult({
  scan,
  imported = false,
  initialAccepted = [],
  t,
  language,
}: Readonly<
  CatalogProps & {
    scan: ScanRun;
    imported?: boolean;
    initialAccepted?: readonly AcceptedWarning[];
  }
>) {
  const [selected, setSelected] = useState(0);
  const accepted = useAcceptedWarnings(initialAccepted);
  return (
    <AuditScreen
      pages={pagesState()}
      project={projectState()}
      accepted={accepted}
      audit={auditState({
        form: { targets: rowsOf(scan) },
        result: { scan, imported, selected, select: setSelected },
      })}
      language={language}
      exporting={false}
      onExportBusy={noop}
      t={t}
    />
  );
}

/** Whole screens, in the order a person meets them. */
export function Screens({ t, language }: Readonly<CatalogProps>) {
  return (
    <>
      <InspectionScreens screens={waitingScreens} t={t} language={language} />

      <Scene name="Screen: live result" t={t} language={language}>
        <InteractiveResult scan={scanOf(liveReport)} t={t} language={language} />
      </Scene>

      <Scene
        name="Screen: live result with one warning accepted and one acceptance ended"
        t={t}
        language={language}
      >
        <InteractiveResult
          scan={scanOf(liveReport)}

          initialAccepted={acceptedStates}
          t={t}
          language={language}
        />
      </Scene>

      <Scene name="Screen: saved report, Bearer 401, redirect stopped" t={t} language={language}>
        <InteractiveResult scan={scanOf(savedReport)} imported t={t} language={language} />
      </Scene>

      <Scene name="Screen: an address that redirects to another site" t={t} language={language}>
        <InteractiveResult scan={scanOf(movedReport)} t={t} language={language} />
      </Scene>

      <InspectionScreens screens={formScreens} t={t} language={language} />

      <Scene name="Screen: result of several addresses, one not checked" t={t} language={language}>
        <InteractiveResult scan={severalScan} t={t} language={language} />
      </Scene>
      <Scene name="Screen: comparison of two saved reports" t={t} language={language}>
        <ComparisonView result={comparison} sides="files" onBack={noop} t={t} />
      </Scene>
      <Scene name="Screen: audit compared with a saved report" t={t} language={language}>
        <ComparisonView result={auditComparison} sides="saved" onBack={noop} t={t} />
      </Scene>
      <Scene
        name="Screen: scan of several addresses compared with a baseline"
        t={t}
        language={language}
      >
        <ComparisonView result={scanComparison} sides="saved" onBack={noop} t={t} />
      </Scene>
      <Scene name="Screen: about" t={t} language={language}>
        <AboutScreen version={__APP_VERSION__} author={__APP_AUTHOR__} t={t} />
      </Scene>
    </>
  );
}
