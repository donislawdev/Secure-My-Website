import type { useAudit } from "./useAudit";

export function AuditForm({
  audit,
  exporting,
  t,
}: {
  audit: ReturnType<typeof useAudit>;
  exporting: boolean;
  t: (key: string) => string;
}) {
  return (
    <form className="scan-form panel" onSubmit={audit.scan} aria-busy={audit.busy}>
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
            value={audit.url}
            maxLength={4096}
            onChange={(e) => audit.setUrl(e.target.value)}
            disabled={audit.busy || exporting}
            required
          />
        </div>
        <button
          className="primary"
          type="submit"
          disabled={audit.busy || exporting || !audit.url.trim()}
        >
          {audit.busy ? (
            <span className="spinner" aria-hidden="true" />
          ) : (
            <span aria-hidden="true">↗</span>
          )}
          {t(audit.busy && !audit.opening ? "app.scanning" : "app.start")}
        </button>
      </div>
      <label className="probe-option">
        <input
          type="checkbox"
          checked={audit.probeHttp3}
          disabled={audit.busy || exporting}
          onChange={(event) => audit.setProbeHttp3(event.target.checked)}
          aria-describedby="probe-help"
        />
        {t("protocol.option")}
      </label>
      {audit.probeHttp3 && (
        <p id="probe-help" className="muted">
          {t("protocol.probeHelp")}
        </p>
      )}
      <div className="auth-fields">
        <label htmlFor="authentication">{t("auth.mode")}</label>
        <select
          id="authentication"
          value={audit.authentication}
          disabled={audit.busy || exporting}
          onChange={(e) =>
            audit.changeAuthentication(e.target.value === "bearer" ? "bearer" : "none")
          }
        >
          {(["none", "bearer"] as const).map((mode) => (
            <option key={mode} value={mode}>
              {t(`auth.${mode}`)}
            </option>
          ))}
        </select>
        {audit.authentication === "bearer" && (
          <>
            <label htmlFor="bearer-token">{t("auth.token")}</label>
            <div className="url-field">
              <input
                id="bearer-token"
                ref={audit.tokenInput}
                type="password"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={8192}
                required
                disabled={audit.busy || exporting}
                aria-describedby="bearer-note"
              />
            </div>
            <p className="request-note" id="bearer-note">
              {t("auth.inputNote")}
            </p>
          </>
        )}
      </div>
      <p className="request-note">
        {t(audit.authentication === "bearer" ? "auth.requestNote" : "app.requestNote")}
      </p>
    </form>
  );
}
