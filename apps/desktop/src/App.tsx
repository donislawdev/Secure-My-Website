import { useEffect, useMemo, useState } from "react";
import { AuditScreen } from "./audit/AuditScreen";
import { AboutScreen } from "./shell/AboutScreen";
import { AppBar, Page } from "./shell/AppBar";
import { Button } from "./ui/Button";
import { useAudit } from "./useAudit";
import { useProjectFile } from "./useProjectFile";
import { useAcceptedWarnings } from "./useAcceptedWarnings";
import { usePageSearch } from "./usePageSearch";
import { translator, type Language } from "./i18n.ts";

export function App() {
  const [language, setLanguage] = useState<Language>("en");
  const [screen, setScreen] = useState<"audit" | "about">("audit");
  const [exporting, setExporting] = useState(false);
  const audit = useAudit(exporting);
  const accepted = useAcceptedWarnings();
  const project = useProjectFile(audit, accepted, language);
  const pages = usePageSearch(audit, language);
  const t = useMemo(() => translator(language), [language]);
  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);
  const locked = audit.busy || exporting || project.busy || pages.busy;

  // Everything that opens or saves a file of the window is here, in one place. What
  // acts on a result is in the header of that result.
  const actions =
    screen === "about" ? (
      <Button variant="quiet" icon="arrowLeft" onClick={() => setScreen("audit")}>
        {t("app.back")}
      </Button>
    ) : (
      <>
        <Button
          variant="quiet"
          icon="folderOpen"
          disabled={locked}
          onClick={() => void project.open()}
        >
          {t("project.open")}
        </Button>
        <Button
          variant="quiet"
          icon="save"
          disabled={locked || !audit.canSubmit}
          onClick={() => void project.save()}
        >
          {t("project.save")}
        </Button>
        <Button
          variant="quiet"
          icon="file"
          disabled={locked}
          onClick={() => void audit.openReport(language)}
        >
          {t("import.title")}
        </Button>
        <Button variant="quiet" icon="info" disabled={locked} onClick={() => setScreen("about")}>
          {t("app.about")}
        </Button>
      </>
    );

  return (
    <>
      <AppBar
        language={language}
        onLanguage={setLanguage}
        locked={locked}
        actions={actions}
        t={t}
      />
      <Page label={t(screen === "about" ? "about.title" : "inspect.title")}>
        {screen === "about" ? (
          <AboutScreen version={__APP_VERSION__} author={__APP_AUTHOR__} t={t} />
        ) : (
          <AuditScreen
            audit={audit}
            project={project}
            accepted={accepted}
            pages={pages}
            language={language}
            exporting={exporting}
            onExportBusy={setExporting}
            t={t}
          />
        )}
        <p className="page__footer">{t("app.scope")}</p>
      </Page>
    </>
  );
}
