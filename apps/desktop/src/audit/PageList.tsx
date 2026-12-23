import { memo } from "react";
import { Checkbox } from "../ui/Form";
import { Tag } from "../ui/Tag";
import { sectionCountText, type PageView } from "../pages.ts";
import { fill, type Translate } from "../i18n.ts";
import "./pages.css";

/**
 * Found pages by section, each with a box to choose it. The suggested pages are
 * marked. Once a scan is full, only chosen pages can be changed. It can draw hundreds of
 * rows, so it is drawn again only when something in it changed.
 */
export const PageList = memo(function PageList({
  view,
  selected,
  full,
  disabled,
  onToggle,
  t,
}: Readonly<{
  view: PageView;
  selected: ReadonlySet<number>;
  /** As many pages are chosen as one scan checks. */
  full: boolean;
  disabled: boolean;
  onToggle: (index: number, on: boolean) => void;
  t: Translate;
}>) {
  return (
    <div className="page-list" role="group" aria-label={t("pages.listName")}>
      {view.sections.length === 0 && <p className="page-list__note">{t("pages.noMatch")}</p>}
      {view.sections.map((section) => (
        <fieldset className="page-list__section" key={section.name}>
          <legend className="page-list__heading">
            <span className="page-list__name">{section.name}</span>
            <span className="page-list__note">{sectionCountText(section, t)}</span>
          </legend>
          <ul className="page-list__pages">
            {section.shown.map((page) => (
              <li className="page-list__page" key={page.index}>
                <Checkbox
                  data
                  checked={selected.has(page.index)}
                  disabled={disabled || (full && !selected.has(page.index))}
                  label={page.address}
                  onChange={(on) => onToggle(page.index, on)}
                />
                {page.suggested && <Tag tone="accent">{t("pages.suggestedTag")}</Tag>}
              </li>
            ))}
          </ul>
          {section.more > 0 && (
            <p className="page-list__note">
              {fill(t("pages.sectionMore"), { count: section.more })}
            </p>
          )}
        </fieldset>
      ))}
      {view.inOtherSections > 0 && (
        <p className="page-list__note">
          {fill(t("pages.listMore"), { count: view.inOtherSections })}
        </p>
      )}
    </div>
  );
});
