import { useState } from "react";
import { Button } from "../ui/Button";
import { Checkbox } from "../ui/Form";
import { Panel } from "../ui/Panel";
import { useReportExport } from "../useReportExport";
import { reportFormats } from "../exportFormats.ts";
import { fill, type Language, type Translate } from "../i18n.ts";
import "./result.css";

/** Saves the current result to a new file. Nothing is fetched again. */
export function ExportPanel({
  language,
  bearer,
  addresses,
  disabled,
  onBusyChange,
  t,
}: {
  language: Language;
  bearer: boolean;
  /** How many addresses the scan has. They all go into one file. */
  addresses: number;
  disabled: boolean;
  onBusyChange: (busy: boolean) => void;
  t: Translate;
}) {
  const { busy, message, error, save } = useReportExport(language, onBusyChange);
  const [includeToken, setIncludeToken] = useState(false);
  return (
    <Panel title={t("export.title")} description={t("export.note")} busy={busy}>
      <div className="export__actions">
        {reportFormats.map((format) => (
          <Button
            key={format}
            icon="save"
            disabled={busy || disabled}
            onClick={() => {
              setIncludeToken(false);
              void save(format, bearer && includeToken);
            }}
          >
            {t(`export.${format}`)}
          </Button>
        ))}
      </div>
      <p className="export__formats">{t("export.formats")}</p>
      {addresses > 1 && (
        <p className="export__formats">{fill(t("scan.exportAll"), { count: addresses })}</p>
      )}
      {bearer && (
        <Checkbox
          checked={includeToken}
          disabled={busy || disabled}
          label={t("export.includeToken")}
          onChange={setIncludeToken}
        />
      )}
      <p
        role={error ? "alert" : "status"}
        className={error ? "export__status export__status--error" : "export__status"}
      >
        {t(message ?? "export.newFile")}
      </p>
    </Panel>
  );
}
