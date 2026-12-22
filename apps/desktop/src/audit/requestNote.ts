import {
  EXPOSED_FILE_REQUESTS,
  LIST_SECONDS,
  MAX_FOLDERS,
  MAX_LISTING_FOLDERS,
  MAX_SOURCE_MAPS,
} from "../exposedFiles/list.ts";
import { fill, type Translate } from "../i18n.ts";

/** What the scan sends, said before it starts, for the options chosen in the form. */
export function requestNote(
  form: { bearer: boolean; preloadList: boolean; exposedFiles: boolean; ownPaths: number },
  t: Translate,
): string {
  const note = [t(form.bearer ? "auth.requestNote" : "app.requestNote")];
  if (form.preloadList) note.push(t("preloadList.requestNote"));
  if (form.exposedFiles) {
    note.push(
      fill(t("exposedFiles.requestNote"), {
        count: EXPOSED_FILE_REQUESTS,
        folders: MAX_FOLDERS,
        listings: MAX_LISTING_FOLDERS,
        maps: MAX_SOURCE_MAPS,
        seconds: LIST_SECONDS,
      }),
    );
    if (form.ownPaths > 0)
      note.push(fill(t("exposedFiles.ownRequestNote"), { count: form.ownPaths }));
  }
  return note.join(" ");
}
