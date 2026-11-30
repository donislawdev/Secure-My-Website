import { Callout } from "../ui/Callout";
import { Panel } from "../ui/Panel";
import { StatusGlyph } from "./StatusGlyph";
import { presentCounts, scanFailures, type ScanRun } from "../scan.ts";
import { fill, type Translate } from "../i18n.ts";
import "./scan.css";

/**
 * Every address of a scan with the statuses of its checks, or that it has no
 * report. Choosing an address shows its result below.
 */
export function ScanOverview({
  scan,
  selected,
  onSelect,
  t,
}: {
  scan: ScanRun;
  selected: number;
  onSelect: (index: number) => void;
  t: Translate;
}) {
  const total = scan.entries.length;
  const failed = scanFailures(scan);
  return (
    <Panel title={t("scan.title")} description={t("scan.lead")}>
      <p className="scan__summary">
        {fill(t("scan.summary"), { total, checked: total - failed, failed })}
      </p>
      {failed > 0 && (
        <Callout tone="caution" title={t("scan.incompleteTitle")}>
          {t("scan.incomplete")}
        </Callout>
      )}
      <ol className="scan__list" aria-label={t("scan.title")}>
        {scan.entries.map((entry, index) => (
          <li key={entry.address}>
            <button
              type="button"
              className="scan__entry"
              aria-current={index === selected ? "true" : undefined}
              onClick={() => onSelect(index)}
            >
              <span className="scan__position">{index + 1}</span>
              <span className="scan__address">{entry.address}</span>
              <span className="scan__result">
                {entry.report ? (
                  presentCounts(entry.report).map(({ status, count }) => (
                    <span className={`scan__count status--${status}`} key={status}>
                      <StatusGlyph status={status} />
                      {count}
                      <span className="visually-hidden">{t(`status.${status}`)}</span>
                    </span>
                  ))
                ) : (
                  <span className="scan__count status--warning">
                    <StatusGlyph status="warning" />
                    {t("scan.notChecked")}
                  </span>
                )}
              </span>
            </button>
          </li>
        ))}
      </ol>
    </Panel>
  );
}
