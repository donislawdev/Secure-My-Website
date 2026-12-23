import { Help } from "./Help";
import { OwnPathsField } from "./OwnPathsField";
import { Checkbox, FormRow } from "../ui/Form";
import type { AuditForm } from "../useAuditForm";
import {
  EXPOSED_FILES,
  MAX_FOLDERS,
  MAX_LISTING_FOLDERS,
  MAX_OWN_PATHS,
  MAX_SOURCE_MAPS,
} from "../exposedFiles/list.ts";
import { fill, type Translate } from "../i18n.ts";

/** Whether the scan looks for exposed files, and then the paths the user adds to them. */
export function ExposedFilesRows({
  form,
  disabled,
  onOpenOwnPaths,
  t,
}: Readonly<{
  form: AuditForm;
  disabled: boolean;
  /** Opens the dialog for a file of paths, in the language of the window. */
  onOpenOwnPaths: () => void;
  t: Translate;
}>) {
  const optionHelp = fill(t("exposedFiles.optionHelp"), {
    count: EXPOSED_FILES.length,
    folders: MAX_FOLDERS,
    listings: MAX_LISTING_FOLDERS,
    maps: MAX_SOURCE_MAPS,
  });
  return (
    <>
      <FormRow
        label={t("check.exposedfiles")}
        help={<Help t={t}>{optionHelp}</Help>}
        hint={form.exposedFiles ? t("exposedFiles.optionHint") : undefined}
        hintId="exposed-files-hint"
      >
        <Checkbox
          checked={form.exposedFiles}
          disabled={disabled}
          label={t("exposedFiles.option")}
          describedBy={form.exposedFiles ? "exposed-files-hint" : undefined}
          onChange={form.setExposedFiles}
        />
      </FormRow>
      {form.exposedFiles && (
        <FormRow
          label={t("exposedFiles.own")}
          help={<Help t={t}>{fill(t("exposedFiles.ownHelp"), { max: MAX_OWN_PATHS })}</Help>}
        >
          <OwnPathsField
            state={form.ownPaths.state}
            disabled={disabled}
            onOpen={onOpenOwnPaths}
            onRemove={form.ownPaths.clear}
            t={t}
          />
        </FormRow>
      )}
    </>
  );
}
