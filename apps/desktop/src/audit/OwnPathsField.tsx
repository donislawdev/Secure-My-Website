import { ActionRow } from "../ui/ActionRow";
import { Button } from "../ui/Button";
import { StatusLine } from "../ui/StatusLine";
import { fill, type Translate } from "../i18n.ts";
import { ownPathsErrorText } from "../exposedFiles/ownPaths.ts";
import type { OwnPathsState } from "../useOwnPaths";

/**
 * The paths the user adds to the exposed files: a button that reads them from a
 * file, then the file and how many paths it gave, with a button that removes them.
 */
export function OwnPathsField({
  state,
  disabled,
  onOpen,
  onRemove,
  t,
}: Readonly<{
  state: OwnPathsState;
  disabled: boolean;
  onOpen: () => void;
  onRemove: () => void;
  t: Translate;
}>) {
  if (state.kind === "loaded") {
    const { fileName, paths } = state.choice;
    return (
      <ActionRow>
        <StatusLine>
          {fill(t("exposedFiles.ownFromFile"), { name: fileName, count: paths.length })}
        </StatusLine>
        <Button icon="close" disabled={disabled} onClick={onRemove}>
          {t("exposedFiles.ownRemove")}
        </Button>
      </ActionRow>
    );
  }
  return (
    <>
      <ActionRow>
        <Button icon="file" busy={state.kind === "opening"} disabled={disabled} onClick={onOpen}>
          {t("exposedFiles.ownOpen")}
        </Button>
      </ActionRow>
      {state.kind === "error" && <StatusLine error>{ownPathsErrorText(state.error, t)}</StatusLine>}
    </>
  );
}
