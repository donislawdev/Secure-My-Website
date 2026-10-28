import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import en from "../../../resources/en.json";
import pl from "../../../resources/pl.json";
import { isReport, statuses } from "./model";
import type { FindingStatus, Report } from "./model";
import { ReportExport } from "./ReportExport";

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
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const dictionary: Record<string, string> = language === "en" ? en : pl;
  const t = (key: string) => dictionary[key] ?? en["error.response"];
  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);
  const counts = (status: FindingStatus) =>
    report?.findings.filter((f) => f.status === status).length ?? 0;

  async function scan(event: FormEvent) {
    event.preventDefault();
    if (busy || exporting) return;
    setError(null);
    setReport(null);
    if (!isTauri()) {
      setError("error.desktopOnly");
      return;
    }
    setBusy(true);
    try {
      const result: unknown = await invoke("audit_url", { url });
      if (!isReport(result)) throw "error.response";
      setReport(result);
    } catch (e: unknown) {
      setError(typeof e === "string" && e.startsWith("error.") && e in en ? e : "error.worker");
    } finally {
      setBusy(false);
    }
  }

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
            disabled={exporting}
            onClick={() => setPage("audit")}
          >
            <span aria-hidden="true">◎</span>
            {t("app.audit")}
          </button>
          <button
            className={page === "about" ? "nav-item active" : "nav-item"}
            disabled={exporting}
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
            disabled={exporting}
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
              <form className="scan-form panel" onSubmit={scan} aria-busy={busy}>
                <label htmlFor="target-url">{t("app.inputLabel")}</label>
                <div className="input-row">
                  <div className="url-field">
                    <span aria-hidden="true">↗</span>
                    <input
                      id="target-url"
                      type="text"
                      inputMode="url"
                      autoComplete="url"
                      autoCapitalize="none"
                      spellCheck={false}
                      placeholder={t("app.placeholder")}
                      value={url}
                      maxLength={4096}
                      onChange={(e) => setUrl(e.target.value)}
                      disabled={busy || exporting}
                      required
                    />
                  </div>
                  <button
                    className="primary"
                    type="submit"
                    disabled={busy || exporting || !url.trim()}
                  >
                    {busy ? (
                      <span className="spinner" aria-hidden="true" />
                    ) : (
                      <span aria-hidden="true">↗</span>
                    )}
                    {t(busy ? "app.scanning" : "app.start")}
                  </button>
                </div>
                <p className="request-note">{t("app.requestNote")}</p>
              </form>
              <div aria-live="polite" aria-atomic="true">
                {busy && <p className="busy-message">{t("app.scanning")}</p>}
                {error && (
                  <section className="error-message" role="alert">
                    <strong>{t("app.errorTitle")}</strong>
                    <p>{t(error)}</p>
                  </section>
                )}
              </div>
              {report ? (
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
                  <ReportExport language={language} t={t} onBusyChange={setExporting} />
                  {report.redirectStopped && <p className="notice">{t("app.redirectNotice")}</p>}
                  {!report.redirectStopped &&
                    (report.httpStatus < 200 || report.httpStatus >= 300) && (
                      <p className="notice">{t("app.statusNotice")}</p>
                    )}
                  <div className="summary-grid">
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
                              value={counts(status)}
                            />
                            <span>{counts(status)}</span>
                          </div>
                        ))}
                      </div>
                    </section>
                    <section className="panel snapshot-note">
                      <div className="small-symbol">
                        <Shield />
                      </div>
                      <h3>{t("app.protocol")}</h3>
                      <p>{t("app.resultsNote")}</p>
                      <p className="muted">{t("app.scope")}</p>
                    </section>
                  </div>
                  <h3 className="findings-title">{t("app.findings")}</h3>
                  <div className="finding-list">
                    {report.findings.map((f) => (
                      <details className={`finding ${f.status}`} key={f.id}>
                        <summary>
                          <span className="status-marker" aria-hidden="true" />
                          <span className="finding-title">{t(f.titleKey)}</span>
                          <span className="status-badge">{t(`status.${f.status}`)}</span>
                          <span className="disclosure" aria-hidden="true">
                            ⌄
                          </span>
                        </summary>
                        <p>{t(f.detailKey)}</p>
                      </details>
                    ))}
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
