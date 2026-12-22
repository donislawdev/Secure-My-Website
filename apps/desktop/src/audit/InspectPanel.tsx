import { AddressList } from "./AddressList";
import { AcceptedList } from "./AcceptedList";
import { OwnPathsField } from "./OwnPathsField";
import { ActionBar } from "../ui/ActionBar";
import { Button } from "../ui/Button";
import { Checkbox, FormGrid, FormRow, SegmentedControl, TextInput } from "../ui/Form";
import { Hint } from "../ui/Hint";
import { Panel } from "../ui/Panel";
import { StatusLine } from "../ui/StatusLine";
import type { Authentication, useAudit } from "../useAudit";
import type { useProjectFile } from "../useProjectFile";
import type { AcceptedWarningsState } from "../useAcceptedWarnings";
import type { PageSearch } from "../usePageSearch";
import { projectStatusText } from "../project.ts";
import { maxScanAddresses } from "../scan.ts";
import { fill, type Translate } from "../i18n.ts";
import {
  EXPOSED_FILE_REQUESTS,
  EXPOSED_FILES,
  LIST_SECONDS,
  MAX_FOLDERS,
  MAX_LISTING_FOLDERS,
  MAX_OWN_PATHS,
  MAX_SOURCE_MAPS,
} from "../exposedFiles/list.ts";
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
}: {
  audit: ReturnType<typeof useAudit>;
  project: ReturnType<typeof useProjectFile>;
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
}) {
  const disabled = audit.busy || project.busy || locked;
  const bearer = audit.authentication === "bearer";
  const help = (text: string) => <Hint label={t("hint.more")}>{text}</Hint>;
  const own = audit.ownPaths.kind === "loaded" ? audit.ownPaths.choice.paths.length : 0;
  const requestNote = [
    t(bearer ? "auth.requestNote" : "app.requestNote"),
    ...(audit.exposedFiles
      ? [
          fill(t("exposedFiles.requestNote"), {
            count: EXPOSED_FILE_REQUESTS,
            folders: MAX_FOLDERS,
            listings: MAX_LISTING_FOLDERS,
            maps: MAX_SOURCE_MAPS,
            seconds: LIST_SECONDS,
          }),
        ]
      : []),
    ...(audit.exposedFiles && own > 0
      ? [fill(t("exposedFiles.ownRequestNote"), { count: own })]
      : []),
  ].join(" ");
  return (
    <Panel
      title={t("inspect.title")}
      titleLevel={1}
      help={help(t("inspect.description"))}
      busy={project.busy}
    >
      <form
        className="inspect"
        onSubmit={(event) => void audit.submit(event)}
        aria-busy={audit.busy}
      >
        <FormGrid>
          <FormRow
            label={t(audit.targets.length > 1 ? "scan.addresses" : "app.inputLabel")}
            htmlFor="target-url-0"
            help={help(t("scan.pasteHint"))}
          >
            <AddressList
              rows={audit.targets}
              limit={maxScanAddresses}
              disabled={disabled}
              invalidPosition={audit.errorPosition}
              truncated={audit.pasteTruncated}
              describedBy="target-note"
              onChange={audit.setTarget}
              onAdd={audit.addTarget}
              onRemove={audit.removeTarget}
              onPaste={audit.pasteTargets}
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
          <FormRow label={t("auth.mode")} labelId="access-label">
            <SegmentedControl<Authentication>
              name="authentication"
              value={audit.authentication}
              labelledBy="access-label"
              disabled={disabled}
              options={[
                { value: "none", label: t("auth.none") },
                { value: "bearer", label: t("auth.bearer") },
              ]}
              onChange={audit.changeAuthentication}
            />
          </FormRow>
          {bearer && (
            <FormRow
              label={t("auth.token")}
              htmlFor="bearer-token"
              help={help(t("auth.inputNote"))}
            >
              <TextInput
                id="bearer-token"
                type="password"
                inputRef={audit.tokenInput}
                maxLength={8192}
                required
                disabled={disabled}
              />
            </FormRow>
          )}
          <FormRow label={t("inspect.options")} help={help(t("protocol.probeHelp"))}>
            <Checkbox
              checked={audit.probeHttp3}
              disabled={disabled}
              label={t("protocol.option")}
              onChange={audit.setProbeHttp3}
            />
          </FormRow>
          <FormRow
            label={t("check.exposedfiles")}
            help={help(
              fill(t("exposedFiles.optionHelp"), {
                count: EXPOSED_FILES.length,
                folders: MAX_FOLDERS,
                listings: MAX_LISTING_FOLDERS,
                maps: MAX_SOURCE_MAPS,
              }),
            )}
            hint={audit.exposedFiles ? t("exposedFiles.optionHint") : undefined}
            hintId="exposed-files-hint"
          >
            <Checkbox
              checked={audit.exposedFiles}
              disabled={disabled}
              label={t("exposedFiles.option")}
              describedBy={audit.exposedFiles ? "exposed-files-hint" : undefined}
              onChange={audit.setExposedFiles}
            />
          </FormRow>
          {audit.exposedFiles && (
            <FormRow
              label={t("exposedFiles.own")}
              help={help(fill(t("exposedFiles.ownHelp"), { max: MAX_OWN_PATHS }))}
            >
              <OwnPathsField
                state={audit.ownPaths}
                disabled={disabled}
                onOpen={onOpenOwnPaths}
                onRemove={audit.removeOwnPaths}
                t={t}
              />
            </FormRow>
          )}
          <FormRow label={t("accepted.title")} help={help(t("accepted.hint"))}>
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
        <ActionBar note={requestNote} noteId="target-note">
          <Button
            type="submit"
            variant="primary"
            size="large"
            busy={audit.busy && !audit.opening}
            disabled={disabled || !audit.canSubmit}
          >
            {t(audit.busy && !audit.opening ? "inspect.running" : "inspect.start")}
          </Button>
        </ActionBar>
      </form>
    </Panel>
  );
}
