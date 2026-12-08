import type { ReactNode } from "react";
import { Callout } from "../ui/Callout";
import { Hint } from "../ui/Hint";
import { Panel } from "../ui/Panel";
import { StatusGlyph } from "./StatusGlyph";
import { groupLabelKey, presentGroups } from "./status.ts";
import { scanFailures, type ScanRun } from "../scan.ts";
import { fill, type Translate } from "../i18n.ts";
import "./scan.css";

/**
 * Every address of a scan with its checks counted in the same groups as its result,
 * or that it has no report. Choosing an address shows its result below. As the
 * first section of the result, it carries what can be done with the whole scan.
 */
export function ScanOverview({
  scan,
  selected,
  actions,
  status,
  onSelect,
  t,
}: {
  scan: ScanRun;
  selected: number;
  actions?: ReactNode | undefined;
  /** What saving the report said last. */
  status?: ReactNode | undefined;
  onSelect: (index: number) => void;
  t: Translate;
}) {
  const total = scan.entries.length;
  const failed = scanFailures(scan);
  return (
    <Panel
      title={t("scan.title")}
      help={<Hint label={t("hint.more")}>{t("scan.lead")}</Hint>}
      actions={actions}
    >
      <p className="scan__summary">
        {fill(t("scan.summary"), { total, checked: total - failed, failed })}
      </p>
      {status}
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
                  presentGroups(entry.report.findings).map(({ group, count }) => (
                    <span className={`scan__count status--${group.statuses[0]}`} key={group.key}>
                      {group.statuses.map((status) => (
                        <StatusGlyph key={status} status={status} />
                      ))}
                      {count}
                      <span className="visually-hidden">{t(groupLabelKey(group))}</span>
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
