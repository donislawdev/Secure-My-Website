import { useState } from "react";
import { Button } from "../ui/Button";
import { Disclosure } from "../ui/Disclosure";
import { Hint } from "../ui/Hint";
import { Panel } from "../ui/Panel";
import { StatusGlyph } from "./StatusGlyph";
import { CheckList, type OpenRows } from "./CheckList";
import { judgementOf, type Acceptance } from "./AcceptedSection";
import { byPriority, groupLabelKey, statusGroups, type StatusGroup } from "./status.ts";
import type { Finding } from "../model.ts";
import type { ObservedSettings } from "../observedSettings.ts";
import { fill, type Translate } from "../i18n.ts";
import "./summary.css";

/**
 * Every check of one response, grouped by what it asks of the reader: problems to
 * fix, settings worth a look, settings in order, and the results that need nothing,
 * folded at the end. A counter per group and a bar with one segment per check
 * come first.
 */
export function ChecksPanel({
  findings,
  settings,
  rows,
  acceptance,
  t,
}: {
  findings: readonly Finding[];
  settings: ObservedSettings;
  rows: OpenRows;
  /** The project's accepted warnings, for a scan run from the form. */
  acceptance?: Acceptance | undefined;
  t: Translate;
}) {
  const [foldedOpen, setFoldedOpen] = useState(false);
  const ordered = byPriority(findings);
  const groups = statusGroups.map((group) => ({
    group,
    findings: ordered.filter((f) => group.statuses.includes(f.status)),
  }));
  const hasFolded = groups.some((g) => g.group.folded && g.findings.length > 0);
  const allOpen =
    ordered.length > 0 && ordered.every((f) => rows.open.has(f.id)) && (!hasFolded || foldedOpen);
  const warnings = ordered.filter((f) => f.status === "warning").length;
  const accepted = acceptance
    ? findings.filter((f) => judgementOf(f, acceptance)?.verdict === "accepted").length
    : 0;
  return (
    <Panel
      title={t("checks.title")}
      help={<Hint label={t("hint.more")}>{t("checks.description")}</Hint>}
      actions={
        <Button
          icon={allOpen ? "collapse" : "expand"}
          disabled={ordered.length === 0}
          onClick={() => {
            rows.setAll(allOpen ? [] : ordered.map((f) => f.id));
            setFoldedOpen(!allOpen);
          }}
        >
          {t(allOpen ? "checks.collapseAll" : "checks.expandAll")}
        </Button>
      }
    >
      <div className="summary">
        <ul className="summary__counters" aria-label={t("checks.countsLabel")}>
          {groups.map(({ group, findings: inGroup }) => (
            <li
              key={group.key}
              className={`counter status--${group.statuses[0]}${
                inGroup.length === 0 ? " counter--none" : ""
              }`}
            >
              <span className="counter__value">
                {group.statuses.map((status) => (
                  <StatusGlyph key={status} status={status} />
                ))}
                {inGroup.length}
              </span>
              <span className="counter__label">{t(groupLabelKey(group))}</span>
            </li>
          ))}
        </ul>
        <div className="summary__bar" aria-hidden="true">
          {ordered.map((finding) => (
            <span key={finding.id} className={`summary__segment status--${finding.status}`} />
          ))}
        </div>
        {accepted > 0 && (
          <p className="summary__note">{fill(t("accepted.pageSummary"), { accepted, warnings })}</p>
        )}
      </div>
      {groups.map(({ group, findings: inGroup }) => {
        if (inGroup.length === 0) return null;
        const label = t(groupLabelKey(group));
        const list = (
          <CheckList
            findings={inGroup}
            settings={settings}
            open={rows.open}
            onToggle={rows.toggle}
            showStatus={group.statuses.length > 1}
            acceptance={acceptance}
            label={label}
            t={t}
          />
        );
        return group.folded ? (
          <Disclosure
            key={group.key}
            look="heading"
            summary={<GroupTitle group={group} count={inGroup.length} label={label} />}
            open={foldedOpen}
            onToggle={setFoldedOpen}
          >
            {list}
          </Disclosure>
        ) : (
          <section key={group.key} className="check-group">
            <h3 className="check-group__heading">
              <GroupTitle group={group} count={inGroup.length} label={label} />
            </h3>
            {list}
          </section>
        );
      })}
    </Panel>
  );
}

/** The glyph, the words and the number of checks of one group. */
function GroupTitle({ group, count, label }: { group: StatusGroup; count: number; label: string }) {
  return (
    <span className={`check-group__title status--${group.statuses[0]}`}>
      {group.statuses.map((status) => (
        <StatusGlyph key={status} status={status} />
      ))}
      <span>{label}</span>
      <span className="check-group__count">{count}</span>
    </span>
  );
}
