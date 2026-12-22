import { Hint } from "../ui/Hint";
import { checkIds } from "../checks.ts";
import type { Translate } from "../i18n.ts";
import "./check-catalogue.css";

/**
 * Every check the program runs, by name, with what it looks at behind an
 * information icon. Built from the list of checks, so it never falls behind it.
 */
export function CheckCatalogue({ t }: { t: Translate }) {
  return (
    <ul className="check-catalogue">
      {checkIds.map((id) => (
        <li key={id}>
          <span>{t(`check.${id}`)}</span>
          <Hint label={t("hint.more")}>{t(`purpose.${id}`)}</Hint>
        </li>
      ))}
    </ul>
  );
}
