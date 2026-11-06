import type { Language } from "./useReportExport";
import { useState } from "react";
import { useReportExport } from "./useReportExport";

export function ReportExport({
  language,
  t,
  onBusyChange,
  disabled,
  bearer,
}: {
  language: Language;
  t: (key: string) => string;
  onBusyChange: (busy: boolean) => void;
  disabled: boolean;
  bearer: boolean;
}) {
  const { busy, message, error, save } = useReportExport(language, onBusyChange);
  const [includeToken, setIncludeToken] = useState(false);
  return (
    <section className="report-export" aria-label={t("export.title")} aria-busy={busy}>
      <h3>{t("export.title")}</h3>
      <p className="request-note">{t("export.note")}</p>
      {bearer && (
        <label>
          <input
            type="checkbox"
            checked={includeToken}
            disabled={busy || disabled}
            onChange={(event) => setIncludeToken(event.target.checked)}
          />{" "}
          {t("export.includeToken")}
        </label>
      )}
      <div className="export-actions">
        {(["json", "markdown"] as const).map((format) => (
          <button
            className="secondary"
            type="button"
            disabled={busy || disabled}
            key={format}
            onClick={() => {
              setIncludeToken(false);
              void save(format, bearer && includeToken);
            }}
          >
            {t(`export.${format}`)}
          </button>
        ))}
      </div>
      <p role={error ? "alert" : "status"} className={error ? "notice" : "request-note"}>
        {message ? t(message) : t("export.newFile")}
      </p>
    </section>
  );
}
