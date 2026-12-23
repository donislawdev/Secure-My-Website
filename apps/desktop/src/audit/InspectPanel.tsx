import { AcceptedList } from "./AcceptedList";
import { AccessRows } from "./AccessRows";
import { AddressList } from "./AddressList";
import { ExposedFilesRows } from "./ExposedFilesRows";
import { Help } from "./Help";
import { requestNote } from "./requestNote.ts";
import { ActionBar } from "../ui/ActionBar";
import { Button } from "../ui/Button";
import { Checkbox, FormGrid, FormRow } from "../ui/Form";
import { Panel } from "../ui/Panel";
import { StatusLine } from "../ui/StatusLine";
import type { Audit } from "../useAudit";
import type { ProjectFile } from "../useProjectFile";
import type { AcceptedWarningsState } from "../useAcceptedWarnings";
import type { PageSearch } from "../usePageSearch";
import { projectStatusText } from "../project.ts";
import { maxScanAddresses } from "../scan.ts";
import type { Translate } from "../i18n.ts";
import "./inspect.css";

/**
 * The one main action of the window: which addresses to inspect and how. The form
 * ends with what the inspection sends and the button that starts it. Explanations
 * wait behind the information icons, so the form shows only what to fill in.
 */
export function InspectPanel({
  audit,
  project,
  accepted,
  pages,
  today,
  unused,
  locked,
  onOpenOwnPaths,
  t,
}: Readonly<{
  audit: Audit;
  project: ProjectFile;
  accepted: AcceptedWarningsState;
  pages: PageSearch;
  /** YYYY-MM-DD in UTC. */
  today: string;
  /** Accepted warnings that covered nothing in the scan on screen, zero-based. */
  unused: readonly number[];
  locked: boolean;
  /** Opens the dialog for a file of paths, in the language of the window. */
  onOpenOwnPaths: () => void;
  t: Translate;
}>) {
  const { form } = audit;
  const disabled = audit.busy || project.busy || locked;
  const scanning = audit.run.kind === "scanning";
  const note = requestNote(
    {
      bearer: form.authentication === "bearer",
      preloadList: form.preloadList,
      exposedFiles: form.exposedFiles,
      ownPaths: form.ownPaths.paths.length,
    },
    t,
  );
  return (
    <Panel
      title={t("inspect.title")}
      titleLevel={1}
      help={<Help t={t}>{t("inspect.description")}</Help>}
      busy={project.busy}
    >
      <form
        className="inspect"
        onSubmit={(event) => void audit.submit(event)}
        aria-busy={audit.busy}
      >
        <FormGrid>
          <FormRow
            label={t(form.targets.length > 1 ? "scan.addresses" : "app.inputLabel")}
            htmlFor="target-url-0"
            help={<Help t={t}>{t("scan.pasteHint")}</Help>}
          >
            <AddressList
              rows={form.targets}
              limit={maxScanAddresses}
              disabled={disabled}
              invalidPosition={form.invalidPosition}
              truncated={form.pasteTruncated}
              describedBy="target-note"
              onChange={form.setTarget}
              onAdd={form.addTarget}
              onRemove={form.removeTarget}
              onPaste={form.pasteTargets}
              actions={
                <Button
                  icon="search"
                  disabled={disabled}
                  expanded={pages.open}
                  onClick={pages.open ? pages.close : pages.show}
                >
                  {t("pages.find")}
                </Button>
              }
              t={t}
            />
          </FormRow>
          <AccessRows form={form} disabled={disabled} t={t} />
          <FormRow label={t("inspect.options")} help={<Help t={t}>{t("protocol.probeHelp")}</Help>}>
            <Checkbox
              checked={form.probeHttp3}
              disabled={disabled}
              label={t("protocol.option")}
              onChange={form.setProbeHttp3}
            />
          </FormRow>
          <FormRow
            label={t("check.preloadlist")}
            help={<Help t={t}>{t("preloadList.optionHelp")}</Help>}
          >
            <Checkbox
              checked={form.preloadList}
              disabled={disabled}
              label={t("preloadList.option")}
              onChange={form.setPreloadList}
            />
          </FormRow>
          <ExposedFilesRows form={form} disabled={disabled} onOpenOwnPaths={onOpenOwnPaths} t={t} />
          <FormRow label={t("accepted.title")} help={<Help t={t}>{t("accepted.hint")}</Help>}>
            <AcceptedList
              list={accepted.list}
              today={today}
              unused={unused}
              invalid={accepted.invalid}
              disabled={disabled}
              onRemove={accepted.remove}
              t={t}
            />
          </FormRow>
          {project.status.kind !== "hint" && (
            <FormRow label={t("project.title")}>
              <StatusLine error={project.status.kind === "error"}>
                {projectStatusText(project.status, t)}
              </StatusLine>
            </FormRow>
          )}
        </FormGrid>
        <ActionBar note={note} noteId="target-note">
          <Button
            type="submit"
            variant="primary"
            size="large"
            busy={scanning}
            disabled={disabled || form.filled.length === 0}
          >
            {t(scanning ? "inspect.running" : "inspect.start")}
          </Button>
        </ActionBar>
      </form>
    </Panel>
  );
}
