import { Fragment, useState } from "react";
import { PermissionPolicyTable } from "./PermissionPolicyTable";
import { statuses } from "./model";
import { observedSetting, settingRows, settingState } from "./observedSettings";
import type { ObservedSettings } from "./observedSettings";
import type { Finding, FindingStatus, StatusFilter } from "./model";

export function FindingList({
  findings,
  settings,
  counts,
  filter,
  onFilter,
  t,
}: {
  findings: readonly Finding[];
  settings: ObservedSettings | null;
  counts: Record<FindingStatus, number>;
  filter: StatusFilter;
  onFilter: (status: StatusFilter) => void;
  t: (key: string) => string;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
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
      <div className="finding-list audit-findings">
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
        {summary && (
          <span role="status" className="muted">
            {summary}
          </span>
        )}
        <div className="audit-table-scroll">
          <table className="audit-table" aria-label={t("app.findings")}>
            <thead>
              <tr>
                {["finding.check", "finding.state", "finding.observed", "finding.assessment"].map(
                  (key) => (
                    <th key={key} scope="col">
                      {t(key)}
                    </th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {findings
                .filter((f) => filter === "all" || f.status === filter)
                .map((f) => {
                  const open = expanded === f.id;
                  const detailId = `audit-detail-${f.id}`;
                  const permissionPolicies =
                    f.id === "permissions" ? settings?.permissionPolicies : undefined;
                  const rows =
                    !permissionPolicies && (open || f.id === "permissions")
                      ? settingRows(f.id, settings, t, !open)
                      : [];
                  const inlineFacts = f.id === "permissions" && rows.length > 0;
                  const facts = rows.length > 0 && (
                    <dl className="setting-facts">
                      {rows.map((row) => (
                        <div key={row.key}>
                          <dt>{row.label}</dt>
                          <dd>{row.value}</dd>
                        </div>
                      ))}
                    </dl>
                  );
                  return (
                    <Fragment key={f.id}>
                      <tr className={f.status}>
                        <th scope="row">
                          <button
                            type="button"
                            className="table-disclosure"
                            aria-expanded={open}
                            aria-controls={detailId}
                            onClick={() => setExpanded(open ? null : f.id)}
                          >
                            <span aria-hidden="true">{open ? "▾" : "▸"}</span>
                            {t(f.titleKey)}
                          </button>
                        </th>
                        <td>{t(settingState(f, settings))}</td>
                        <td className="observed-value">
                          {inlineFacts ? facts : observedSetting(f, settings, t)}
                        </td>
                        <td>
                          <span className="status-badge">{t(`status.${f.status}`)}</span>
                        </td>
                      </tr>
                      {permissionPolicies && (
                        <tr className="table-settings">
                          <td colSpan={4}>
                            <PermissionPolicyTable
                              settings={permissionPolicies}
                              t={t}
                              compact={!open}
                            />
                          </td>
                        </tr>
                      )}
                      <tr hidden={!open} id={detailId} className="table-explanation">
                        <td colSpan={4}>
                          {!inlineFacts && facts}
                          {f.id === "permissions" && settings?.permissionPolicies && (
                            <p>{t("permissions.scope")}</p>
                          )}
                          {f.id === "cors" && rows.length > 0 && (
                            <p>{t("finding.corsDeclarations")}</p>
                          )}
                          <p>{t(f.detailKey)}</p>
                          <p>
                            <strong>{t("finding.nextStep")}</strong>
                            <br />
                            {t(f.guidanceKey)}
                          </p>
                        </td>
                      </tr>
                    </Fragment>
                  );
                })}
              {filter !== "all" && counts[filter] === 0 && (
                <tr>
                  <td colSpan={4}>{t("finding.emptyFilter")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
