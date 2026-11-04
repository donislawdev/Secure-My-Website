import type { Language } from "./useReportExport";
import { useReportExport } from "./useReportExport";

export function ReportExport({
  language,
  t,
  onBusyChange,
  disabled,
}: {
  language: Language;
  t: (key: string) => string;
  onBusyChange: (busy: boolean) => void;
  disabled: boolean;
}) {
  const { busy, message, error, save } = useReportExport(language, onBusyChange);
  return (
    <section className="report-export" aria-label={t("export.title")} aria-busy={busy}>
      <h3>{t("export.title")}</h3>
      <p className="request-note">{t("export.note")}</p>
      <div className="export-actions">
        {(["json", "markdown"] as const).map((format) => (
          <button
            className="secondary"
            type="button"
            disabled={busy || disabled}
            key={format}
            onClick={() => void save(format)}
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
