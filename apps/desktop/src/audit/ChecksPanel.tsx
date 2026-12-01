import { Button } from "../ui/Button";
import { Hint } from "../ui/Hint";
import { Panel } from "../ui/Panel";
import { StatusGlyph } from "./StatusGlyph";
import { CheckList, useOpenRows, visibleFindings } from "./CheckList";
import { judgementOf, type Acceptance } from "./AcceptedSection";
import { byPriority, statusPriority } from "./status.ts";
import { countFindingsByStatus, type Finding, type StatusFilter } from "../model.ts";
import type { ObservedSettings } from "../observedSettings.ts";
import { fill, type Translate } from "../i18n.ts";
import "./summary.css";

/**
 * The answer to "is anything wrong here": one counter per status, each a filter
 * for the list below, a bar with one segment per check, then the checks.
 */
export function ChecksPanel({
  findings,
  settings,
  filter,
  onFilter,
  acceptance,
  t,
}: {
  findings: readonly Finding[];
  settings: ObservedSettings;
  filter: StatusFilter;
  onFilter: (filter: StatusFilter) => void;
  /** The project's accepted warnings, for a scan run from the form. */
  acceptance?: Acceptance | undefined;
  t: Translate;
}) {
  const counts = countFindingsByStatus(findings);
  const accepted = acceptance
    ? findings.filter((f) => judgementOf(f, acceptance)?.verdict === "accepted").length
    : 0;
  const shown = visibleFindings(findings, filter);
  const rows = useOpenRows();
  const allOpen = shown.length > 0 && shown.every((f) => rows.open.has(f.id));
  return (
    <Panel
      title={t("checks.title")}
      help={<Hint label={t("hint.more")}>{t("checks.description")}</Hint>}
      actions={
        <Button
          icon={allOpen ? "collapse" : "expand"}
          disabled={shown.length === 0}
          onClick={() => rows.setAll(allOpen ? [] : shown.map((f) => f.id))}
        >
          {t(allOpen ? "checks.collapseAll" : "checks.expandAll")}
        </Button>
      }
    >
      <div className="summary">
        <div className="summary__counters" role="group" aria-label={t("checks.filterLabel")}>
          <button
            type="button"
            className="counter"
            aria-pressed={filter === "all"}
            onClick={() => onFilter("all")}
          >
            <span className="counter__value">{findings.length}</span>
            <span className="counter__label">{t("checks.all")}</span>
          </button>
          {statusPriority.map((status) => (
            <button
              type="button"
              key={status}
              className={`counter status--${status}`}
              aria-pressed={filter === status}
              disabled={counts[status] === 0}
              onClick={() => onFilter(filter === status ? "all" : status)}
            >
              <span className="counter__value">
                <StatusGlyph status={status} />
                {counts[status]}
              </span>
              <span className="counter__label">{t(`status.${status}`)}</span>
            </button>
          ))}
        </div>
        <div className="summary__bar" aria-hidden="true">
          {byPriority(findings).map((finding) => (
            <span
              key={finding.id}
              className={`summary__segment status--${finding.status}${
                filter !== "all" && filter !== finding.status ? " summary__segment--dimmed" : ""
              }`}
            />
          ))}
        </div>
        {accepted > 0 && (
          <p className="summary__filter">
            {fill(t("accepted.pageSummary"), { accepted, warnings: counts.warning })}
          </p>
        )}
        {filter !== "all" && (
          <p className="summary__filter" role="status">
            {fill(t("checks.filtered"), {
              status: t(`status.${filter}`),
              shown: shown.length,
              total: findings.length,
            })}
          </p>
        )}
      </div>
      <CheckList
        findings={shown}
        settings={settings}
        open={rows.open}
        onToggle={rows.toggle}
        acceptance={acceptance}
        t={t}
      />
    </Panel>
  );
}
