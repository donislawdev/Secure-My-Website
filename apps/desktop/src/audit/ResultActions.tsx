import { useState } from "react";
import { Button } from "../ui/Button";
import { Checkbox } from "../ui/Form";
import { Popover } from "../ui/Popover";
import { Tag } from "../ui/Tag";
import type { useReportExport } from "../useReportExport";
import { reportFormats } from "../exportFormats.ts";
import { fill, type Translate } from "../i18n.ts";
import "./result.css";

export type ReportExport = ReturnType<typeof useReportExport>;

/**
 * What can be done with the result on screen, in the header of its first section:
 * where it came from, comparing it with a saved report and saving it. A report
 * opened from a file is never saved again. Nothing is fetched again either way.
 */
export function ResultActions({
  imported,
  compareLabel,
  bearer,
  addresses,
  exporter,
  disabled,
  onCompare,
  t,
}: Readonly<{
  imported: boolean;
  compareLabel: string;
  bearer: boolean;
  /** How many addresses the scan has. They all go into one file. */
  addresses: number;
  exporter: ReportExport;
  disabled: boolean;
  onCompare: () => void;
  t: Translate;
}>) {
  const [includeToken, setIncludeToken] = useState(false);
  return (
    <>
      <Tag tone={imported ? "neutral" : "accent"}>
        {t(imported ? "result.tagFile" : "result.tagLive")}
      </Tag>
      <Button icon="compare" disabled={disabled} onClick={onCompare}>
        {compareLabel}
      </Button>
      {!imported && (
        <Popover label={t("export.title")} icon="save" disabled={disabled || exporter.busy}>
          {(close) => (
            <>
              <ul className="export-menu">
                {reportFormats.map((format) => (
                  <li className="export-menu__item" key={format}>
                    <Button
                      icon="save"
                      onClick={() => {
                        close();
                        setIncludeToken(false);
                        void exporter.save(format, bearer && includeToken);
                      }}
                    >
                      {t(`export.${format}`)}
                    </Button>
                    <span className="export-menu__use">{t(`export.${format}Use`)}</span>
                  </li>
                ))}
              </ul>
              {bearer && (
                <Checkbox
                  checked={includeToken}
                  label={t("export.includeToken")}
                  onChange={setIncludeToken}
                />
              )}
              <p className="export-menu__note">{t("export.note")}</p>
              {addresses > 1 && (
                <p className="export-menu__note">
                  {fill(t("scan.exportAll"), { count: addresses })}
                </p>
              )}
              <p className="export-menu__note">{t("export.newFile")}</p>
            </>
          )}
        </Popover>
      )}
    </>
  );
}
