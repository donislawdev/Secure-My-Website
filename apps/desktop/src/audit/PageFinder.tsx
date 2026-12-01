import { PageResult } from "./PageResult";
import { ActionRow } from "../ui/ActionRow";
import { Button } from "../ui/Button";
import { FormGrid, FormRow, TextInput } from "../ui/Form";
import { Panel } from "../ui/Panel";
import { StatusLine } from "../ui/StatusLine";
import type { PageSearch } from "../usePageSearch";
import { pagesErrorText } from "../pages.ts";
import { fill, type Translate } from "../i18n.ts";
import "./pages.css";

/**
 * Finds pages to check, in the sitemaps of a site or in a file, and puts the chosen
 * ones in the address fields. Nothing found is checked until the scan starts.
 */
export function PageFinder({
  pages,
  disabled,
  t,
}: {
  pages: PageSearch;
  /** Another operation of the window is running. */
  disabled: boolean;
  t: Translate;
}) {
  const { status } = pages;
  const searching = status.kind === "searching";
  const off = disabled || pages.busy;
  return (
    <Panel
      title={t("pages.title")}
      description={t("pages.description")}
      busy={pages.busy}
      actions={
        <Button variant="quiet" icon="close" disabled={pages.busy} onClick={pages.close}>
          {t("pages.close")}
        </Button>
      }
    >
      <FormGrid>
        <FormRow
          label={t("pages.sourceLabel")}
          htmlFor="pages-site"
          hint={t("pages.sourceHint")}
          hintId="pages-source-hint"
        >
          <form className="page-finder__source" onSubmit={pages.submitSearch}>
            <TextInput
              id="pages-site"
              data
              value={pages.site}
              placeholder={t("pages.sitePlaceholder")}
              maxLength={4096}
              disabled={off}
              describedBy="pages-source-hint"
              onChange={pages.setSite}
            />
            <Button type="submit" icon="search" busy={searching} disabled={off || !pages.canSearch}>
              {t(searching ? "pages.searching" : "pages.search")}
            </Button>
            <Button
              variant="quiet"
              icon="folderOpen"
              busy={status.kind === "choosing"}
              disabled={off}
              onClick={pages.openFile}
            >
              {t("pages.openFile")}
            </Button>
          </form>
          {searching && (
            <ActionRow>
              <StatusLine>
                {fill(t("pages.statusSearching"), { address: status.address })}
              </StatusLine>
              <Button variant="quiet" icon="stop" busy={pages.stopping} onClick={pages.stop}>
                {t(pages.stopping ? "pages.stopping" : "pages.stop")}
              </Button>
            </ActionRow>
          )}
          {status.kind === "choosing" && <StatusLine>{t("pages.statusChoosing")}</StatusLine>}
          {status.kind === "error" && (
            <StatusLine error>{pagesErrorText(status.error, t)}</StatusLine>
          )}
        </FormRow>
        {status.kind === "found" && (
          <PageResult
            choice={status.choice}
            filter={pages.filter}
            selection={pages.selection}
            disabled={disabled}
            onFilter={pages.setFilter}
            onToggle={pages.toggle}
            onSuggested={pages.selectSuggested}
            onClear={pages.clearSelection}
            onUse={pages.use}
            t={t}
          />
        )}
      </FormGrid>
    </Panel>
  );
}
