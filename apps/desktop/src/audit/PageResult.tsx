import { useDeferredValue, useMemo } from "react";
import { PageList } from "./PageList";
import { Help } from "./Help";
import { ActionBar } from "../ui/ActionBar";
import { ActionRow } from "../ui/ActionRow";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Disclosure } from "../ui/Disclosure";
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
import { fill, type Translate } from "../i18n.ts";
import "./pages.css";

/**
 * The rows of the form for found pages: what was found and left out, a filter, the
 * list to choose from and, at the end, the action that puts the chosen pages in the
 * form. What the search left out stays folded until asked for.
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
}: Readonly<{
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
}>) {
  // The field shows each key at once, and the list follows when there is time.
  const listFilter = useDeferredValue(filter);
  const view = useMemo(() => pageView(choice, listFilter), [choice, listFilter]);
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
            <Disclosure summary={fill(t("pages.notesShow"), { count: choice.notes.length })}>
              <ul className="page-finder__notes">
                {choice.notes.map((note) => (
                  <li key={note.key}>{noteText(note, t)}</li>
                ))}
              </ul>
            </Disclosure>
          </Callout>
        )}
      </FormRow>
      {found && (
        <>
          <FormRow
            label={t("pages.filterLabel")}
            htmlFor="pages-filter"
            help={<Help t={t}>{t("pages.filterHint")}</Help>}
          >
            <TextInput
              id="pages-filter"
              data
              value={filter}
              placeholder={t("pages.filterPlaceholder")}
              maxLength={4096}
              disabled={disabled}
              onChange={onFilter}
            />
          </FormRow>
          <FormRow label={t("pages.listLabel")}>
            <ActionRow>
              <Button disabled={disabled} onClick={onSuggested}>
                {t("pages.selectSuggested")}
              </Button>
              <Button disabled={disabled || selection.size === 0} onClick={onClear}>
                {t("pages.clearSelection")}
              </Button>
            </ActionRow>
            <PageList
              view={view}
              selected={selection}
              full={selection.size >= maxScanAddresses}
              disabled={disabled}
              onToggle={onToggle}
              t={t}
            />
          </FormRow>
        </>
      )}
      {found && (
        <ActionBar
          note={
            <>
              <span role="status">{selectedText(selection, t)}</span>
              <Help t={t}>{t("pages.useHint")}</Help>
            </>
          }
        >
          <Button
            variant="primary"
            disabled={disabled || selection.size === 0}
            describedBy="pages-use-hint"
            onClick={onUse}
          >
            {t("pages.use")}
          </Button>
          <span className="visually-hidden" id="pages-use-hint">
            {t("pages.useHint")}
          </span>
        </ActionBar>
      )}
    </>
  );
}
