import { useEffect, useState } from "react";
import en from "../../../resources/en.json";
import pl from "../../../resources/pl.json";
import { authenticationContextKey, countFindingsByStatus, probeResultKey, statuses } from "./model";
import { FindingList } from "./FindingList";
import { ComparisonResults } from "./ComparisonResults";
import { ReportExport } from "./ReportExport";
import { AuditForm } from "./AuditForm";
import { useAudit } from "./useAudit";

function Shield({ large = false }: { large?: boolean }) {
  return (
    <svg
      className={large ? "shield large" : "shield"}
      viewBox="0 0 32 36"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M16 2 29 7v10c0 8-6 13-13 17C9 30 3 25 3 17V7L16 2Z"
        stroke="currentColor"
        strokeWidth="2"
      />
      <path
        d="m10 18 4 4 8-9"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function App() {
  const [language, setLanguage] = useState<"en" | "pl">("en");
  const [page, setPage] = useState<"audit" | "about">("audit");
  const [exporting, setExporting] = useState(false);
  const audit = useAudit(exporting);
  const { busy, opening, imported, error, report } = audit;
  const dictionary: Record<string, string> = language === "en" ? en : pl;
  const t = (key: string) => dictionary[key] ?? en["error.response"];
  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);
  const counts = countFindingsByStatus(report?.findings ?? []);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <Shield />
          </div>
          <span>{t("app.name")}</span>
        </div>
        <span className="preview-label">{t("app.preview")}</span>
        <nav aria-label={t("app.name")}>
          <button
            className={page === "audit" ? "nav-item active" : "nav-item"}
            disabled={exporting || busy}
            onClick={() => setPage("audit")}
          >
            <span aria-hidden="true">◎</span>
            {t("app.audit")}
          </button>
          <button
            className={page === "about" ? "nav-item active" : "nav-item"}
            disabled={exporting || busy}
            onClick={() => setPage("about")}
          >
            <span aria-hidden="true">ⓘ</span>
            {t("app.about")}
          </button>
        </nav>
        <div className="sidebar-bottom">
          <span className="live-dot" />
          {t("app.local")}
          <span className="version">v0.1.0</span>
        </div>
      </aside>
      <main>
        <header className="topbar">
          <span>{t("app.audit")}</span>
          <select
            aria-label={t("app.language")}
            value={language}
            disabled={exporting || busy}
            onChange={(e) => setLanguage(e.target.value === "pl" ? "pl" : "en")}
          >
            <option value="en">{t("language.en")}</option>
            <option value="pl">{t("language.pl")}</option>
          </select>
        </header>
        <div className="content">
          {page === "about" ? (
            <section className="about panel">
              <Shield large />
              <p className="eyebrow">{t("app.preview")}</p>
              <h1>{t("app.aboutTitle")}</h1>
              <p>{t("app.aboutBody")}</p>
              <code>{t("app.aboutCli")}</code>
              <button className="secondary" onClick={() => setPage("audit")}>
                {t("app.back")}
              </button>
            </section>
          ) : (
            <>
              <section className="hero">
                <p className="eyebrow">{t("app.eyebrow")}</p>
                <h1>{t("app.title")}</h1>
                <p className="subtitle">{t("app.subtitle")}</p>
              </section>
              <AuditForm audit={audit} exporting={exporting} t={t} />
              <div className="export-actions">
                <button
                  className="secondary"
                  type="button"
                  disabled={busy || exporting}
                  onClick={() => void audit.openReport(language)}
                >
                  {t("import.title")}
                </button>
                {imported && (
                  <button
                    className="secondary"
                    type="button"
                    disabled={busy || exporting}
                    onClick={() => void audit.openReport(language, "compare")}
                  >
                    {t("compare.action")}
                  </button>
                )}
                {audit.comparison && (
                  <button
                    className="secondary"
                    type="button"
                    disabled={busy || exporting}
                    onClick={audit.closeComparison}
                  >
                    {t("compare.back")}
                  </button>
                )}
              </div>
              <div aria-live="polite" aria-atomic="true">
                {busy && (
                  <p className="busy-message">{t(opening ? "import.opening" : "app.scanning")}</p>
                )}
                {error && (
                  <section className="error-message" role="alert">
                    <strong>{t("app.errorTitle")}</strong>
                    <p>{t(error)}</p>
                    {audit.initialProbeKey && (
                      <p>
                        <strong>{t("protocol.initialProbe")}</strong>
                        <br />
                        {t(audit.initialProbeKey)}
                      </p>
                    )}
                  </section>
                )}
              </div>
              {audit.comparison ? (
                <ComparisonResults result={audit.comparison} t={t} />
              ) : report ? (
                <section className="results" aria-label={t("app.results")}>
                  <div className="result-heading">
                    <div>
                      <p className="eyebrow">{t("app.results")}</p>
                      <h2>{report.origin}</h2>
                    </div>
                    <span className="http-badge">
                      {t("app.http")} {report.httpStatus}
                    </span>
                  </div>
                  <dl className="protocol-facts">
                    <div>
                      <dt>{t("protocol.response")}</dt>
                      <dd>{report.httpVersion ?? t("protocol.unrecorded")}</dd>
                    </div>
                    <div>
                      <dt>{t("protocol.availability")}</dt>
                      <dd>{t(probeResultKey(report.http3Probe))}</dd>
                    </div>
                  </dl>
                  <div className="response-meta">
                    <span>
                      {report.headerCount} {t("app.headers")}
                    </span>
                    <span>
                      {report.redirectsFollowed} {t("app.redirects")}
                    </span>
                    <span>
                      {report.elapsedMs} {t("app.duration")}
                    </span>
                  </div>
                  <p className={report.authentication === "none" ? "muted" : "notice"}>
                    {t(authenticationContextKey(report))}
                  </p>
                  {imported && (
                    <p className="notice" role="status">
                      {t("import.notice")}
                    </p>
                  )}
                  {report.redirectStopped && (
                    <p className="notice">
                      {t(
                        report.authentication === "bearer"
                          ? "auth.redirectNotice"
                          : "app.redirectNotice",
                      )}
                    </p>
                  )}
                  {!report.redirectStopped &&
                    (report.httpStatus < 200 || report.httpStatus >= 300) && (
                      <p className="notice">{t("app.statusNotice")}</p>
                    )}
                  <FindingList
                    findings={report.findings}
                    settings={report.settings ?? null}
                    counts={counts}
                    filter={audit.statusFilter}
                    onFilter={audit.setStatusFilter}
                    t={t}
                  />
                  {!imported && (
                    <ReportExport
                      bearer={report.authentication === "bearer"}
                      language={language}
                      t={t}
                      onBusyChange={setExporting}
                      disabled={busy}
                    />
                  )}
                  <div className="result-distribution">
                    <section className="panel distribution">
                      <h3>{t("app.summary")}</h3>
                      <p className="summary-total">
                        {report.findings.length}
                        <span>{t("app.total")}</span>
                      </p>
                      <div className="bars" aria-label={t("app.distribution")}>
                        {statuses.map((status) => (
                          <div className={`bar-row ${status}`} key={status}>
                            <label htmlFor={`bar-${status}`}>{t(`status.${status}`)}</label>
                            <progress
                              id={`bar-${status}`}
                              max={report.findings.length}
                              value={counts[status]}
                            />
                            <span>{counts[status]}</span>
                          </div>
                        ))}
                      </div>
                    </section>
                  </div>
                </section>
              ) : (
                !busy &&
                !error && (
                  <section className="empty-state panel">
                    <div className="scanner-art">
                      <div className="scanner-ring" />
                      <Shield large />
                    </div>
                    <span className="empty-tag">{t("app.emptyBadge")}</span>
                    <h2>{t("app.emptyTitle")}</h2>
                    <p>{t("app.emptyBody")}</p>
                  </section>
                )
              )}
              <footer>{t("app.scope")}</footer>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
