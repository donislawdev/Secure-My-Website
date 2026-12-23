import { useState } from "react";
import { Button } from "../ui/Button";
import { Disclosure } from "../ui/Disclosure";
import { Panel } from "../ui/Panel";
import { StatusGlyph } from "./StatusGlyph";
import { CheckList, type OpenRows } from "./CheckList";
import type { Acceptance } from "./AcceptedSection";
import { Help } from "./Help";
import { byPriority, groupLabelKey, statusGroups, type StatusGroup } from "./status.ts";
import type { BugReports } from "../bugReport.ts";
import type { Finding } from "../model.ts";
import type { ObservedSettings } from "../observedSettings.ts";
import type { Translate } from "../i18n.ts";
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
  bugReports,
  t,
}: Readonly<{
  findings: readonly Finding[];
  settings: ObservedSettings;
  rows: OpenRows;
  /** The project's accepted warnings, for a scan run from the form. */
  acceptance?: Acceptance | undefined;
  bugReports?: BugReports | undefined;
  t: Translate;
}>) {
  const [foldedOpen, setFoldedOpen] = useState(false);
  const ordered = byPriority(findings);
  const groups = statusGroups.map((group) => ({
    group,
    findings: ordered.filter((f) => group.statuses.includes(f.status)),
  }));
  const hasFolded = groups.some((g) => g.group.folded && g.findings.length > 0);
  const allOpen =
    ordered.length > 0 && ordered.every((f) => rows.open.has(f.id)) && (!hasFolded || foldedOpen);
  return (
    <Panel
      title={t("checks.title")}
      help={<Help t={t}>{t("checks.description")}</Help>}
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
            bugReports={bugReports}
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
function GroupTitle({
  group,
  count,
  label,
}: Readonly<{ group: StatusGroup; count: number; label: string }>) {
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
