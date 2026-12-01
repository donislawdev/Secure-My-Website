import { AddressList } from "./AddressList";
import { AcceptedList } from "./AcceptedList";
import { Button } from "../ui/Button";
import { Checkbox, FormGrid, FormRow, SegmentedControl, TextInput } from "../ui/Form";
import { Panel } from "../ui/Panel";
import { StatusLine } from "../ui/StatusLine";
import type { Authentication, useAudit } from "../useAudit";
import type { useProjectFile } from "../useProjectFile";
import type { AcceptedWarningsState } from "../useAcceptedWarnings";
import type { PageSearch } from "../usePageSearch";
import { projectStatusText } from "../project.ts";
import { maxScanAddresses } from "../scan.ts";
import type { Translate } from "../i18n.ts";
import "./inspect.css";

/**
 * The one main action of the window: which addresses to inspect and how. A project
 * file keeps the same form for later, here or in the CLI.
 */
export function InspectPanel({
  audit,
  project,
  accepted,
  pages,
  today,
  unused,
  locked,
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
  t: Translate;
}) {
  const disabled = audit.busy || project.busy || locked;
  const bearer = audit.authentication === "bearer";
  return (
    <Panel
      title={t("inspect.title")}
      titleLevel={1}
      description={t("inspect.description")}
      busy={project.busy}
      actions={
        <>
          <Button
            variant="quiet"
            icon="folderOpen"
            disabled={disabled}
            onClick={() => void project.open()}
          >
            {t("project.open")}
          </Button>
          <Button
            variant="quiet"
            icon="save"
            disabled={disabled || !audit.canSubmit}
            onClick={() => void project.save()}
          >
            {t("project.save")}
          </Button>
        </>
      }
    >
      <form className="inspect" onSubmit={audit.submit} aria-busy={audit.busy}>
        <FormGrid>
          <FormRow
            label={t(audit.targets.length > 1 ? "scan.addresses" : "app.inputLabel")}
            htmlFor="target-url-0"
            hint={t(bearer ? "auth.requestNote" : "app.requestNote")}
            hintId="target-note"
          >
            <div className="inspect__address">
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
                    variant="quiet"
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
              <Button
                type="submit"
                variant="primary"
                size="large"
                busy={audit.busy && !audit.opening}
                disabled={disabled || !audit.canSubmit}
              >
                {t(audit.busy && !audit.opening ? "inspect.running" : "inspect.start")}
              </Button>
            </div>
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
              hint={t("auth.inputNote")}
              hintId="bearer-note"
            >
              <TextInput
                id="bearer-token"
                type="password"
                inputRef={audit.tokenInput}
                maxLength={8192}
                required
                disabled={disabled}
                describedBy="bearer-note"
              />
            </FormRow>
          )}
          <FormRow
            label={t("inspect.options")}
            hint={audit.probeHttp3 ? t("protocol.probeHelp") : undefined}
            hintId="probe-help"
          >
            <Checkbox
              checked={audit.probeHttp3}
              disabled={disabled}
              label={t("protocol.option")}
              describedBy={audit.probeHttp3 ? "probe-help" : undefined}
              onChange={audit.setProbeHttp3}
            />
          </FormRow>
          <FormRow label={t("accepted.title")} hint={t("accepted.hint")} hintId="accepted-hint">
            <AcceptedList
              list={accepted.list}
              today={today}
              unused={unused}
              invalid={accepted.invalid}
              disabled={disabled}
              describedBy="accepted-hint"
              onRemove={accepted.remove}
              t={t}
            />
          </FormRow>
          <FormRow label={t("project.title")}>
            <StatusLine error={project.status.kind === "error"}>
              {projectStatusText(project.status, t)}
            </StatusLine>
          </FormRow>
        </FormGrid>
      </form>
    </Panel>
  );
}
