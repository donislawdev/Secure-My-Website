import { Help } from "./Help";
import { checkIds } from "../checks.ts";
import type { Translate } from "../i18n.ts";
import "./check-catalogue.css";

/**
 * Every check the program runs, by name, with what it looks at behind an
 * information icon. Built from the list of checks, so it never falls behind it.
 */
export function CheckCatalogue({ t }: Readonly<{ t: Translate }>) {
  return (
    <ul className="check-catalogue">
      {checkIds.map((id) => (
        <li key={id}>
          <span>{t(`check.${id}`)}</span>
          <Help t={t}>{t(`purpose.${id}`)}</Help>
        </li>
      ))}
    </ul>
  );
}
