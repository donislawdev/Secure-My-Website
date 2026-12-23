import { Fragment } from "react";
import { StatusLabel } from "./StatusGlyph";
import {
  cookieLifetime,
  cookieName,
  cookieScope,
  sameSiteKeys,
  type CookieInventory,
} from "../cookies.ts";
import type { Translate } from "../i18n.ts";
import "../ui/table.css";
import "./cookies.css";

const columns = [
  "cookie.name",
  "cookie.statusColumn",
  "cookie.secureColumn",
  "cookie.httpOnlyColumn",
  "cookie.sameSiteColumn",
  "cookie.sentTo",
  "cookie.lifetime",
];

/**
 * One row per Set-Cookie field in the order received: its status, its
 * protections, where the browser sends it and for how long, then what to know.
 */
export function CookieEvidence({
  inventory,
  t,
}: Readonly<{ inventory: CookieInventory; t: Translate }>) {
  const flag = (set: boolean) => t(set ? "cookie.yes" : "cookie.no");
  return (
    <div className="table-frame">
      <table className="table cookie-table">
        <caption>{t("check.cookies")}</caption>
        <thead>
          <tr>
            {columns.map((key) => (
              <th key={key} scope="col">
                {t(key)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {inventory.records.map((record, index) => (
            <Fragment key={index}>
              <tr>
                <th scope="row" className="cookie-table__name">
                  {record.name ? <code>{record.name}</code> : cookieName(record, t)}
                </th>
                <td>
                  <StatusLabel status={record.status} t={t} />
                </td>
                <td>{flag(record.secure)}</td>
                <td>{flag(record.httpOnly)}</td>
                <td>{t(sameSiteKeys[record.sameSite])}</td>
                <td className="cookie-table__scope">{cookieScope(record, t)}</td>
                <td>{cookieLifetime(record, t)}</td>
              </tr>
              {record.notes.length > 0 && (
                <tr className="cookie-table__notes">
                  <td colSpan={columns.length}>
                    <ul className="table__list">
                      {record.notes.map((note) => (
                        <li key={note}>{t(`cookie.${note}`)}</li>
                      ))}
                    </ul>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}
