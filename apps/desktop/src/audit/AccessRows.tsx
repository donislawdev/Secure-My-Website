import { Help } from "./Help";
import { FormRow, SegmentedControl, TextInput } from "../ui/Form";
import type { AuditForm } from "../useAuditForm";
import type { Authentication } from "../project.ts";
import type { Translate } from "../i18n.ts";

/** Whether the scan sends a token, and the field for it. */
export function AccessRows({
  form,
  disabled,
  t,
}: Readonly<{
  form: AuditForm;
  disabled: boolean;
  t: Translate;
}>) {
  return (
    <>
      <FormRow label={t("auth.mode")} labelId="access-label">
        <SegmentedControl<Authentication>
          name="authentication"
          value={form.authentication}
          labelledBy="access-label"
          disabled={disabled}
          options={[
            { value: "none", label: t("auth.none") },
            { value: "bearer", label: t("auth.bearer") },
          ]}
          onChange={form.changeAuthentication}
        />
      </FormRow>
      {form.authentication === "bearer" && (
        <FormRow
          label={t("auth.token")}
          htmlFor="bearer-token"
          help={<Help t={t}>{t("auth.inputNote")}</Help>}
        >
          <TextInput
            id="bearer-token"
            type="password"
            inputRef={form.tokenInput}
            maxLength={8192}
            required
            disabled={disabled}
          />
        </FormRow>
      )}
    </>
  );
}
