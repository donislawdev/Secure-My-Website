import { useEffect, useState } from "react";
import { Disclosure } from "../ui/Disclosure";
import { Facts } from "../ui/Facts";
import { CheckRow } from "./CheckRow";
import { CookieEvidence } from "./CookieEvidence";
import { DisclosureEvidence } from "./DisclosureEvidence";
import { CspEvidence } from "./CspEvidence";
import { PermissionEvidence } from "./PermissionEvidence";
import { BugReport } from "./BugReport";
import { AcceptedSection, judgementOf, type Acceptance } from "./AcceptedSection";
import type { BugReports } from "../bugReport.ts";
import { evidenceNote } from "../checks.ts";
import type { Finding } from "../model.ts";
import { fill, type Translate } from "../i18n.ts";
import {
  observedSetting,
  settingFactRows,
  settingRows,
  settingState,
  type ObservedSettings,
} from "../observedSettings.ts";
import { asksForAction, isReportable } from "./status.ts";
import { bringIntoView } from "./useReveal.ts";
import "./checks.css";

/** The id of a row's head, which `reveal` scrolls to and focuses. */
export const rowHeadId = (findingId: string) => `check-${findingId}-head`;

/**
 * Which rows are open. `reveal` opens a row from elsewhere on the screen, brings it
 * into view and moves focus to it, instantly when the system asks for reduced motion.
 */
export function useOpenRows() {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const [revealed, setRevealed] = useState<{ id: string } | null>(null);
  useEffect(() => {
    if (!revealed) return;
    const head = document.getElementById(rowHeadId(revealed.id));
    if (!head) return;
    bringIntoView(head, head.closest("li") ?? head);
  }, [revealed]);
  return {
    open,
    toggle: (id: string) =>
      setOpen((current) => {
        const next = new Set(current);
        if (!next.delete(id)) next.add(id);
        return next;
      }),
    setAll: (ids: readonly string[]) => setOpen(new Set(ids)),
    reveal: (id: string) => {
      setOpen((current) => new Set(current).add(id));
      // A new object each time, so the same row can be revealed twice in a row.
      setRevealed({ id });
    },
  };
}

export type OpenRows = ReturnType<typeof useOpenRows>;

/**
 * The word at the end of a row. A group of one status names the status in its
 * heading, so its rows only say whether the project accepts the warning. A group
 * of several statuses names each row's own.
 */
function trailingText(
  finding: Finding,
  showStatus: boolean,
  acceptance: Acceptance | undefined,
  t: Translate,
): string | undefined {
  const status = showStatus ? t(`status.${finding.status}`) : undefined;
  const judgement = acceptance && judgementOf(finding, acceptance);
  if (!judgement) return status;
  const accepted = t(judgement.verdict === "accepted" ? "accepted.short" : "accepted.endedShort");
  return status ? fill(t("accepted.status"), { status, accepted }) : accepted;
}

/**
 * The checks of one group of a response. Each row opens in place to show what the
 * result means, what to do about a problem, and the technical details folded. With
 * `acceptance`, a warning also says whether the project accepts it, and can be
 * accepted. With `bugReports`, a problem can be copied for a ticket.
 */
export function CheckList({
  findings,
  settings,
  open,
  onToggle,
  showStatus,
  acceptance,
  bugReports,
  label,
  t,
}: Readonly<{
  findings: readonly Finding[];
  settings: ObservedSettings;
  open: ReadonlySet<string>;
  onToggle: (id: string) => void;
  /** Whether each row names its status, for a group of several statuses. */
  showStatus: boolean;
  acceptance?: Acceptance | undefined;
  bugReports?: BugReports | undefined;
  label: string;
  t: Translate;
}>) {
  return (
    <ul className="checks" aria-label={label}>
      {findings.map((finding) => (
        <CheckRow
          key={finding.id}
          id={`check-${finding.id}`}
          headId={rowHeadId(finding.id)}
          status={finding.status}
          title={t(finding.titleKey)}
          subtitle={
            <span className="check__observed">{observedSetting(finding, settings, t)}</span>
          }
          trailing={trailingText(finding, showStatus, acceptance, t)}
          open={open.has(finding.id)}
          onToggle={() => onToggle(finding.id)}
        >
          <CheckDetails
            finding={finding}
            settings={settings}
            acceptance={acceptance}
            bugReports={bugReports}
            t={t}
          />
        </CheckRow>
      ))}
    </ul>
  );
}

function CheckDetails({
  finding,
  settings,
  acceptance,
  bugReports,
  t,
}: Readonly<{
  finding: Finding;
  settings: ObservedSettings;
  acceptance: Acceptance | undefined;
  bugReports: BugReports | undefined;
  t: Translate;
}>) {
  const permissionPolicies = finding.id === "permissions" ? settings.permissionPolicies : undefined;
  const csp = finding.id === "csp" ? settings.csp : undefined;
  const cookies = finding.id === "cookies" ? settings.cookies : undefined;
  const disclosure = finding.id === "disclosure" ? settings.disclosure : undefined;
  // The policies of these two are shown below the facts, in tables of their own.
  const rowsFor = csp ? settingFactRows : settingRows;
  const rows = permissionPolicies ? [] : rowsFor(finding.id, settings, t);
  const facts = [
    { key: "state", label: t("finding.state"), value: t(settingState(finding, settings)) },
    ...rows,
  ];
  const note = evidenceNote(finding.id, rows.length);
  return (
    <>
      <div className="check__explain">
        <section className="check__section">
          <h4 className="check__heading">{t("finding.meaning")}</h4>
          <p>{t(finding.detailKey)}</p>
        </section>
        {asksForAction(finding.status) && (
          <section className="check__section check__section--next">
            <h4 className="check__heading">{t("finding.nextStep")}</h4>
            <p>{t(finding.guidanceKey)}</p>
          </section>
        )}
      </div>
      {bugReports && isReportable(finding) && (
        <BugReport check={finding.id} reports={bugReports} t={t} />
      )}
      <Disclosure summary={t("finding.technical")}>
        <Facts facts={facts} />
        {permissionPolicies && <PermissionEvidence settings={permissionPolicies} t={t} />}
        {permissionPolicies && <p className="check__note">{t("permissions.scope")}</p>}
        {csp && <CspEvidence inventory={csp} t={t} />}
        {cookies && <CookieEvidence inventory={cookies} t={t} />}
        {disclosure && <DisclosureEvidence inventory={disclosure} t={t} />}
        {note && <p className="check__note">{t(note)}</p>}
      </Disclosure>
      {acceptance && finding.status === "warning" && (
        <AcceptedSection finding={finding} acceptance={acceptance} t={t} />
      )}
    </>
  );
}
