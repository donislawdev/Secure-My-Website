import { Button } from "../ui/Button";
import { StatusLine } from "../ui/StatusLine";
import type { LinkFailure, ProjectPage } from "../useProjectLinks";
import { fill, type Translate } from "../i18n.ts";

/** The project's repository and its support page, in the top bar on every screen. */
export function ProjectLinks({
  onOpen,
  t,
}: Readonly<{ onOpen: (page: ProjectPage) => void; t: Translate }>) {
  return (
    <>
      <Button variant="quiet" icon="code" onClick={() => onOpen("source")}>
        {t("links.source")}
      </Button>
      <Button variant="quiet" icon="heart" onClick={() => onOpen("support")}>
        {t("links.support")}
      </Button>
    </>
  );
}

/** Says that a page did not open, with its address to open by hand. */
export function LinkFailureLine({ failure, t }: Readonly<{ failure: LinkFailure; t: Translate }>) {
  return (
    <StatusLine error>
      {"address" in failure
        ? fill(t("links.notOpened"), { address: failure.address })
        : t(failure.key)}
    </StatusLine>
  );
}
