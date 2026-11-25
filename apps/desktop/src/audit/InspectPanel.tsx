import { Button } from "../ui/Button";
import { Checkbox, FormGrid, FormRow, SegmentedControl, TextInput } from "../ui/Form";
import { Panel } from "../ui/Panel";
import type { Authentication, useAudit } from "../useAudit";
import type { Translate } from "../i18n.ts";
import "./inspect.css";

/** The one main action of the window: which address to inspect and how. */
export function InspectPanel({
  audit,
  locked,
  t,
}: {
  audit: ReturnType<typeof useAudit>;
  locked: boolean;
  t: Translate;
}) {
  const disabled = audit.busy || locked;
  const bearer = audit.authentication === "bearer";
  return (
    <Panel title={t("inspect.title")} titleLevel={1} description={t("inspect.description")}>
      <form className="inspect" onSubmit={audit.scan} aria-busy={audit.busy}>
        <FormGrid>
          <FormRow
            label={t("app.inputLabel")}
            htmlFor="target-url"
            hint={t(bearer ? "auth.requestNote" : "app.requestNote")}
            hintId="target-note"
          >
            <div className="inspect__address">
              <TextInput
                id="target-url"
                data
                large
                placeholder={t("app.placeholder")}
                value={audit.url}
                maxLength={4096}
                required
                disabled={disabled}
                describedBy="target-note"
                onChange={audit.setUrl}
              />
              <Button
                type="submit"
                variant="primary"
                size="large"
                busy={audit.busy && !audit.opening}
                disabled={disabled || !audit.url.trim()}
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
        </FormGrid>
      </form>
    </Panel>
  );
}
