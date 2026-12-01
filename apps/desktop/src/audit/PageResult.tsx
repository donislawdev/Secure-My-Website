import { useMemo } from "react";
import { PageList } from "./PageList";
import { ActionRow } from "../ui/ActionRow";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { FormRow, TextInput } from "../ui/Form";
import {
  noteText,
  pageView,
  selectedText,
  sourceText,
  summaryText,
  type PageChoice,
  type Selection,
} from "../pages.ts";
import { maxScanAddresses } from "../scan.ts";
import type { Translate } from "../i18n.ts";
import "./pages.css";

/**
 * The rows of the form for found pages: what was found and left out, a filter, the
 * list to choose from and the action that puts the chosen pages in the form.
 */
export function PageResult({
  choice,
  filter,
  selection,
  disabled,
  onFilter,
  onToggle,
  onSuggested,
  onClear,
  onUse,
  t,
}: {
  choice: PageChoice;
  filter: string;
  selection: Selection;
  disabled: boolean;
  onFilter: (filter: string) => void;
  onToggle: (index: number, on: boolean) => void;
  onSuggested: () => void;
  onClear: () => void;
  onUse: () => void;
  t: Translate;
}) {
  const view = useMemo(() => pageView(choice, filter), [choice, filter]);
  const found = choice.pages.length > 0;
  return (
    <>
      <FormRow label={t("pages.resultLabel")}>
        <p className="page-finder__summary">{summaryText(choice, t)}</p>
        <p className="page-finder__note">{sourceText(choice, t)}</p>
        {!found && <Callout tone="caution">{t("pages.noPages")}</Callout>}
        {choice.notes.length > 0 && (
          <Callout
            tone={choice.mayMissPages ? "caution" : "neutral"}
            title={choice.mayMissPages ? t("pages.mayMissTitle") : undefined}
          >
            <ul className="page-finder__notes">
              {choice.notes.map((note) => (
                <li key={note.key}>{noteText(note, t)}</li>
              ))}
            </ul>
          </Callout>
        )}
      </FormRow>
      {found && (
        <>
          <FormRow
            label={t("pages.filterLabel")}
            htmlFor="pages-filter"
            hint={t("pages.filterHint")}
            hintId="pages-filter-hint"
          >
            <TextInput
              id="pages-filter"
              data
              value={filter}
              placeholder={t("pages.filterPlaceholder")}
              maxLength={4096}
              disabled={disabled}
              describedBy="pages-filter-hint"
              onChange={onFilter}
            />
          </FormRow>
          <FormRow label={t("pages.listLabel")}>
            <ActionRow>
              <Button variant="quiet" disabled={disabled} onClick={onSuggested}>
                {t("pages.selectSuggested")}
              </Button>
              <Button variant="quiet" disabled={disabled || selection.size === 0} onClick={onClear}>
                {t("pages.clearSelection")}
              </Button>
              <span className="page-finder__note" role="status">
                {selectedText(selection, t)}
              </span>
            </ActionRow>
            <PageList
              view={view}
              selected={selection}
              full={selection.size >= maxScanAddresses}
              disabled={disabled}
              onToggle={onToggle}
              t={t}
            />
            <ActionRow>
              <Button
                variant="primary"
                disabled={disabled || selection.size === 0}
                describedBy="pages-use-hint"
                onClick={onUse}
              >
                {t("pages.use")}
              </Button>
              <span className="page-finder__note" id="pages-use-hint">
                {t("pages.useHint")}
              </span>
            </ActionRow>
          </FormRow>
        </>
      )}
    </>
  );
}
