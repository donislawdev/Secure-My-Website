import { useState } from "react";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Facts } from "../ui/Facts";
import { AcceptForm } from "./AcceptForm";
import { Help } from "./Help";
import {
  acceptedScopeText,
  judge,
  lastDayText,
  type AcceptDraft,
  type AcceptedWarning,
  type Judgement,
} from "../accepted.ts";
import type { Finding } from "../model.ts";
import { fill, type Translate } from "../i18n.ts";

/** What a warning of the scan on screen needs to be accepted in the project. */
export interface Acceptance {
  /** The page of the report, as the scan names it. */
  page: string;
  /** The scan has more than one address, so a warning can cover every page. */
  several: boolean;
  /** YYYY-MM-DD in UTC. */
  today: string;
  list: readonly AcceptedWarning[];
  disabled: boolean;
  onAdd: (item: AcceptedWarning) => void;
  onRemove: (index: number) => void;
}

export function judgementOf(finding: Finding, acceptance: Acceptance): Judgement | null {
  return judge(acceptance.list, acceptance.page, finding, acceptance.today);
}

/** Whether the project accepts a warning today. An ended acceptance does not count. */
export function isAccepted(finding: Finding, acceptance: Acceptance): boolean {
  return judgementOf(finding, acceptance)?.verdict === "accepted";
}

const emptyDraft: AcceptDraft = { reason: "", scope: "page", lastDay: "", lastDayComplete: true };

/** Why the project accepts the warning, for which pages and until when. */
function AcceptedFacts({ accepted, t }: Readonly<{ accepted: AcceptedWarning; t: Translate }>) {
  const facts = [
    { key: "reason", label: t("accepted.reason"), value: accepted.reason },
    {
      key: "scope",
      label: t("accepted.scope"),
      value: acceptedScopeText(accepted, t),
      data: accepted.address !== undefined,
    },
    { key: "lastDay", label: t("accepted.lastDayLabel"), value: lastDayText(accepted, t) },
  ];
  return <Facts facts={facts} />;
}

/** An acceptance whose last day has passed, with the reason it had. */
function EndedNotice({ accepted, t }: Readonly<{ accepted: AcceptedWarning; t: Translate }>) {
  return (
    <Callout
      tone="caution"
      title={fill(t("accepted.endedTitle"), { lastDay: accepted.lastDay ?? "" })}
    >
      {fill(t("accepted.endedText"), { reason: accepted.reason })}
    </Callout>
  );
}

/** What the project says about the warning now. */
function AcceptedState({
  judgement,
  t,
}: Readonly<{ judgement: ReturnType<typeof judgementOf>; t: Translate }>) {
  if (!judgement) return <p className="check__note">{t("accepted.none")}</p>;
  const { accepted, verdict } = judgement;
  return verdict === "accepted" ? (
    <AcceptedFacts accepted={accepted} t={t} />
  ) : (
    <EndedNotice accepted={accepted} t={t} />
  );
}

/** What the form starts with when an ended acceptance is renewed. */
const renewed = ({ reason, address }: AcceptedWarning): AcceptDraft => ({
  ...emptyDraft,
  reason,
  scope: address === undefined ? "every" : "page",
});

/**
 * Under a warning: whether the project accepts it, until when and why, with the
 * action that changes it. An ended acceptance can be renewed with its old reason.
 */
export function AcceptedSection({
  finding,
  acceptance,
  t,
}: Readonly<{
  finding: Finding;
  acceptance: Acceptance;
  t: Translate;
}>) {
  const [draft, setDraft] = useState<AcceptDraft | null>(null);
  const judgement = judgementOf(finding, acceptance);
  const { disabled } = acceptance;
  const accept = (
    <Button
      icon="check"
      disabled={disabled}
      onClick={() => setDraft(judgement ? renewed(judgement.accepted) : emptyDraft)}
    >
      {t(judgement ? "accepted.acceptAgain" : "accepted.accept")}
    </Button>
  );
  const remove = judgement && (
    <Button icon="close" disabled={disabled} onClick={() => acceptance.onRemove(judgement.index)}>
      {t("accepted.remove")}
    </Button>
  );
  const isAcceptedNow = judgement?.verdict === "accepted";
  return (
    <section className="check__section">
      <div className="check__heading-row">
        <h4 className="check__heading">{t("accepted.sectionTitle")}</h4>
        <Help t={t}>{t("accepted.sectionHelp")}</Help>
      </div>
      {draft ? (
        <AcceptForm
          finding={finding}
          acceptance={acceptance}
          initial={draft}
          onDone={() => setDraft(null)}
          t={t}
        />
      ) : (
        <>
          <AcceptedState judgement={judgement} t={t} />
          {/* The first button stays in its place when its action changes, so removing an
              acceptance keeps the keyboard focus here. */}
          <div className="accept__actions">
            {isAcceptedNow ? remove : accept}
            {!isAcceptedNow && remove}
          </div>
        </>
      )}
    </section>
  );
}
