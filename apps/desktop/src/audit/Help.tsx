import type { ReactNode } from "react";
import { Hint } from "../ui/Hint";
import type { Translate } from "../i18n.ts";

/** An explanation behind the information icon, named the same way everywhere. */
export function Help({ t, children }: Readonly<{ t: Translate; children: ReactNode }>) {
  return <Hint label={t("hint.more")}>{children}</Hint>;
}
