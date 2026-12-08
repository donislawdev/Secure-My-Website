import { useState } from "react";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Facts } from "../ui/Facts";
import { Hint } from "../ui/Hint";
import { AcceptForm } from "./AcceptForm";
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

/**
 * Under a warning: whether the project accepts it, until when and why, with the
 * action that changes it. An ended acceptance can be renewed with its old reason.
 */
export function AcceptedSection({
  finding,
  acceptance,
  t,
}: {
  finding: Finding;
  acceptance: Acceptance;
  t: Translate;
}) {
  const [draft, setDraft] = useState<AcceptDraft | null>(null);
  const judgement = judgementOf(finding, acceptance);
  const remove = judgement && (
    <Button
      icon="close"
      disabled={acceptance.disabled}
      onClick={() => acceptance.onRemove(judgement.index)}
    >
      {t("accepted.remove")}
    </Button>
  );
  return (
    <section className="check__section">
      <div className="check__heading-row">
        <h4 className="check__heading">{t("accepted.sectionTitle")}</h4>
        <Hint label={t("hint.more")}>{t("accepted.sectionHelp")}</Hint>
      </div>
      {draft ? (
        <AcceptForm
          finding={finding}
          acceptance={acceptance}
          initial={draft}
          onDone={() => setDraft(null)}
          t={t}
        />
      ) : judgement?.verdict === "accepted" ? (
        <>
          <Facts
            facts={[
              { key: "reason", label: t("accepted.reason"), value: judgement.accepted.reason },
              {
                key: "scope",
                label: t("accepted.scope"),
                value: acceptedScopeText(judgement.accepted, t),
                data: judgement.accepted.address !== undefined,
              },
              {
                key: "lastDay",
                label: t("accepted.lastDayLabel"),
                value: lastDayText(judgement.accepted, t),
              },
            ]}
          />
          <div className="accept__actions">{remove}</div>
        </>
      ) : judgement ? (
        <>
          <Callout
            tone="caution"
            title={fill(t("accepted.endedTitle"), { lastDay: judgement.accepted.lastDay ?? "" })}
          >
            {fill(t("accepted.endedText"), { reason: judgement.accepted.reason })}
          </Callout>
          <div className="accept__actions">
            <Button
              icon="check"
              disabled={acceptance.disabled}
              onClick={() =>
                setDraft({
                  ...emptyDraft,
                  reason: judgement.accepted.reason,
                  scope: judgement.accepted.address === undefined ? "every" : "page",
                })
              }
            >
              {t("accepted.acceptAgain")}
            </Button>
            {remove}
          </div>
        </>
      ) : (
        <>
          <p className="check__note">{t("accepted.none")}</p>
          <div className="accept__actions">
            <Button
              icon="check"
              disabled={acceptance.disabled}
              onClick={() => setDraft(emptyDraft)}
            >
              {t("accepted.accept")}
            </Button>
          </div>
        </>
      )}
    </section>
  );
}
