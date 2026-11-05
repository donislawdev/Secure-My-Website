import { statuses } from "./model";
import type { Finding, FindingStatus, StatusFilter } from "./model";

export function FindingList({
  findings,
  counts,
  filter,
  onFilter,
  t,
}: {
  findings: readonly Finding[];
  counts: Record<FindingStatus, number>;
  filter: StatusFilter;
  onFilter: (status: StatusFilter) => void;
  t: (key: string) => string;
}) {
  const summary =
    filter === "all"
      ? ""
      : t("filter.summary")
          .replace("{status}", t(`status.${filter}`))
          .replace("{shown}", String(counts[filter]))
          .replace("{total}", String(findings.length))
          .replace("{warnings}", String(counts.warning));

  return (
    <>
      <h3 className="findings-title">{t("app.findings")}</h3>
      <div className="finding-list">
        <div className="filter-controls">
          <label htmlFor="finding-status">{t("filter.label")}</label>
          <select
            id="finding-status"
            value={filter}
            onChange={(event) => onFilter(statuses.find((s) => s === event.target.value) ?? "all")}
          >
            <option value="all">{t("filter.all")}</option>
            {statuses.map((status) => (
              <option key={status} value={status}>
                {t(`status.${status}`)}
              </option>
            ))}
          </select>
        </div>
        <span role="status" className="muted">
          {summary}
        </span>
        {findings.map((f) => (
          <details
            className={`finding ${f.status}`}
            key={f.id}
            hidden={filter !== "all" && f.status !== filter}
          >
            <summary>
              <span className="status-marker" aria-hidden="true" />
              <span className="finding-title">{t(f.titleKey)}</span>
              <span className="status-badge">{t(`status.${f.status}`)}</span>
              <span className="disclosure" aria-hidden="true">
                ⌄
              </span>
            </summary>
            <p>{t(f.detailKey)}</p>
            <p>
              <strong>{t("finding.nextStep")}</strong>
              <br />
              {t(f.guidanceKey)}
            </p>
          </details>
        ))}
      </div>
    </>
  );
}
