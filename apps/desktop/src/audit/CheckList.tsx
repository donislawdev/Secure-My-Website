import { useState } from "react";
import { Facts } from "../ui/Facts";
import { CheckRow } from "./CheckRow";
import { CookieEvidence } from "./CookieEvidence";
import { DisclosureEvidence } from "./DisclosureEvidence";
import { CspEvidence } from "./CspEvidence";
import { PermissionEvidence } from "./PermissionEvidence";
import { AcceptedSection, judgementOf, type Acceptance } from "./AcceptedSection";
import { byPriority } from "./status.ts";
import type { Finding, StatusFilter } from "../model.ts";
import { fill, type Translate } from "../i18n.ts";
import {
  evidenceNote,
  observedSetting,
  settingFactRows,
  settingRows,
  settingState,
  type ObservedSettings,
} from "../observedSettings.ts";
import "./checks.css";

/** Findings shown under a filter, problems first. */
export function visibleFindings(findings: readonly Finding[], filter: StatusFilter): Finding[] {
  return byPriority(findings).filter((f) => filter === "all" || f.status === filter);
}

/** Which rows are open. Open rows stay open while the filter changes. */
export function useOpenRows() {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  return {
    open,
    toggle: (id: string) =>
      setOpen((current) => {
        const next = new Set(current);
        if (!next.delete(id)) next.add(id);
        return next;
      }),
    setAll: (ids: readonly string[]) => setOpen(new Set(ids)),
  };
}

/** The status word of a row, and whether the project accepts the warning. */
function statusText(finding: Finding, acceptance: Acceptance | undefined, t: Translate): string {
  const status = t(`status.${finding.status}`);
  const judgement = acceptance && judgementOf(finding, acceptance);
  if (!judgement) return status;
  const key = judgement.verdict === "accepted" ? "accepted.short" : "accepted.endedShort";
  return fill(t("accepted.status"), { status, accepted: t(key) });
}

/**
 * The checks of one response. Each row opens in place to show what was seen,
 * what it means and the next step. With `acceptance`, a warning also says whether
 * the project accepts it, and can be accepted.
 */
export function CheckList({
  findings,
  settings,
  open,
  onToggle,
  acceptance,
  t,
}: {
  findings: readonly Finding[];
  settings: ObservedSettings;
  open: ReadonlySet<string>;
  onToggle: (id: string) => void;
  acceptance?: Acceptance | undefined;
  t: Translate;
}) {
  if (findings.length === 0) return <p className="checks__empty">{t("finding.emptyFilter")}</p>;
  return (
    <ul className="checks" aria-label={t("app.findings")}>
      {findings.map((finding) => (
        <CheckRow
          key={finding.id}
          id={`check-${finding.id}`}
          status={finding.status}
          title={t(finding.titleKey)}
          subtitle={
            <span className="check__observed">{observedSetting(finding, settings, t)}</span>
          }
          trailing={statusText(finding, acceptance, t)}
          open={open.has(finding.id)}
          onToggle={() => onToggle(finding.id)}
        >
          <CheckDetails finding={finding} settings={settings} acceptance={acceptance} t={t} />
        </CheckRow>
      ))}
    </ul>
  );
}

function CheckDetails({
  finding,
  settings,
  acceptance,
  t,
}: {
  finding: Finding;
  settings: ObservedSettings;
  acceptance: Acceptance | undefined;
  t: Translate;
}) {
  const permissionPolicies = finding.id === "permissions" ? settings.permissionPolicies : undefined;
  const csp = finding.id === "csp" ? settings.csp : undefined;
  const cookies = finding.id === "cookies" ? settings.cookies : undefined;
  const disclosure = finding.id === "disclosure" ? settings.disclosure : undefined;
  const rows = permissionPolicies
    ? []
    : (csp ? settingFactRows : settingRows)(finding.id, settings, t);
  const facts = [
    { key: "state", label: t("finding.state"), value: t(settingState(finding, settings)) },
    ...rows,
  ];
  const note = evidenceNote(finding.id, rows.length);
  return (
    <>
      <section className="check__section">
        <h4 className="check__heading">{t("finding.seen")}</h4>
        <Facts facts={facts} />
        {permissionPolicies && <PermissionEvidence settings={permissionPolicies} t={t} />}
        {permissionPolicies && <p className="check__note">{t("permissions.scope")}</p>}
        {csp && <CspEvidence inventory={csp} t={t} />}
        {cookies && <CookieEvidence inventory={cookies} t={t} />}
        {disclosure && <DisclosureEvidence inventory={disclosure} t={t} />}
        {note && <p className="check__note">{t(note)}</p>}
      </section>
      <div className="check__explain">
        <section className="check__section">
          <h4 className="check__heading">{t("finding.meaning")}</h4>
          <p>{t(finding.detailKey)}</p>
        </section>
        <section className="check__section check__section--next">
          <h4 className="check__heading">{t("finding.nextStep")}</h4>
          <p>{t(finding.guidanceKey)}</p>
        </section>
      </div>
      {acceptance && finding.status === "warning" && (
        <AcceptedSection finding={finding} acceptance={acceptance} t={t} />
      )}
    </>
  );
}
