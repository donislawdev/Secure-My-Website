import { useRef, useState, type FormEvent } from "react";
import { Button } from "../ui/Button";
import { DateInput, FormGrid, FormRow, SegmentedControl, TextInput, unfinished } from "../ui/Form";
import { StatusLine } from "../ui/StatusLine";
import { checkDraft, maxReasonChars, type AcceptDraft, type DraftErrors } from "../accepted.ts";
import type { Finding } from "../model.ts";
import type { Translate } from "../i18n.ts";
import type { Acceptance } from "./AcceptedSection";
import "./accepted.css";

/**
 * Accepts one warning: a reason, the pages it covers and an optional last day.
 * Nothing is added until every field is right, and each problem is named under
 * its field.
 */
export function AcceptForm({
  finding,
  acceptance,
  initial,
  initialErrors = {},
  onDone,
  t,
}: {
  finding: Finding;
  acceptance: Acceptance;
  initial: AcceptDraft;
  /** Problems to show from the start, for the component catalogue. */
  initialErrors?: DraftErrors | undefined;
  onDone: () => void;
  t: Translate;
}) {
  const [draft, setDraft] = useState(initial);
  const [errors, setErrors] = useState<DraftErrors>(initialErrors);
  const lastDayField = useRef<HTMLInputElement>(null);
  const id = (part: string) => `accept-${finding.id}-${part}`;

  function submit(event: FormEvent) {
    event.preventDefault();
    // An unfinished date leaves the value empty, which must not read as "no last day".
    const checked = { ...draft, lastDayComplete: !unfinished(lastDayField.current) };
    const result = checkDraft(checked, finding, acceptance.page, acceptance.list, acceptance.today);
    if ("errors" in result) {
      setErrors(result.errors);
      return;
    }
    acceptance.onAdd(result.item);
    onDone();
  }

  return (
    <form className="accept" onSubmit={submit} noValidate aria-label={t("accepted.accept")}>
      <FormGrid>
        <FormRow
          label={t("accepted.reason")}
          htmlFor={id("reason")}
          hint={t("accepted.reasonHint")}
          hintId={id("reason-hint")}
        >
          <TextInput
            id={id("reason")}
            value={draft.reason}
            maxLength={maxReasonChars}
            required
            invalid={errors.reason !== undefined}
            disabled={acceptance.disabled}
            describedBy={id("reason-hint")}
            onChange={(reason) => setDraft({ ...draft, reason })}
          />
          {errors.reason && <StatusLine error>{t(errors.reason)}</StatusLine>}
        </FormRow>
        {acceptance.several && (
          <FormRow label={t("accepted.scope")} labelId={id("scope")}>
            <SegmentedControl<AcceptDraft["scope"]>
              name={id("scope")}
              value={draft.scope}
              labelledBy={id("scope")}
              disabled={acceptance.disabled}
              options={[
                { value: "page", label: t("accepted.scopePage") },
                { value: "every", label: t("accepted.scopeEvery") },
              ]}
              onChange={(scope) => setDraft({ ...draft, scope })}
            />
          </FormRow>
        )}
        <FormRow
          label={t("accepted.lastDayLabel")}
          htmlFor={id("last-day")}
          hint={t("accepted.lastDayHint")}
          hintId={id("last-day-hint")}
        >
          <DateInput
            id={id("last-day")}
            value={draft.lastDay}
            min={acceptance.today}
            invalid={errors.lastDay !== undefined}
            disabled={acceptance.disabled}
            describedBy={id("last-day-hint")}
            inputRef={lastDayField}
            onChange={(lastDay) => setDraft({ ...draft, lastDay })}
          />
          {errors.lastDay && <StatusLine error>{t(errors.lastDay)}</StatusLine>}
        </FormRow>
        <FormRow label="">
          <div className="accept__actions">
            <Button type="submit" variant="secondary" icon="check" disabled={acceptance.disabled}>
              {t("accepted.add")}
            </Button>
            <Button variant="quiet" disabled={acceptance.disabled} onClick={onDone}>
              {t("accepted.cancel")}
            </Button>
          </div>
          {errors.limit && <StatusLine error>{t(errors.limit)}</StatusLine>}
        </FormRow>
      </FormGrid>
    </form>
  );
}
