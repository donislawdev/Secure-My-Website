import { useId } from "react";
import { Icon } from "../ui/Icon";
import { StatusGlyph } from "./StatusGlyph";
import type { Summary } from "./summary.ts";
import { fill, type Translate } from "../i18n.ts";
import "./checks.css";
import "./verdict.css";

/**
 * The answer at the top of a result: one sentence in the colour of its status,
 * then the problems to fix first, numbered. Each of them opens its check in the
 * list below. A warning the project accepts is not among them, and a line says
 * how many are accepted.
 */
export function Verdict({
  verdict,
  onOpen,
  t,
}: Readonly<{
  verdict: Summary;
  onOpen: (findingId: string) => void;
  t: Translate;
}>) {
  const headingId = useId();
  return (
    <div className="verdict">
      <p className={`verdict__sentence status--${verdict.tone}`}>
        <StatusGlyph status={verdict.tone} />
        <span>{t(verdict.sentenceKey)}</span>
      </p>
      {verdict.startWith.length > 0 && (
        <section className="verdict__start" aria-labelledby={headingId}>
          <h3 className="check__heading" id={headingId}>
            {t("summary.startWith")}
          </h3>
          <ol className="verdict__list">
            {verdict.startWith.map((finding, index) => (
              <li key={finding.id}>
                <button
                  type="button"
                  className={`verdict__item status--${finding.status}`}
                  onClick={() => onOpen(finding.id)}
                >
                  <span className="verdict__number" aria-hidden="true">
                    {index + 1}
                  </span>
                  <span className="verdict__text">
                    <span className="verdict__title">{t(finding.titleKey)}</span>
                    <span className="verdict__step">{t(finding.guidanceKey)}</span>
                  </span>
                  <Icon name="chevronRight" />
                </button>
              </li>
            ))}
          </ol>
        </section>
      )}
      {verdict.accepted > 0 && (
        <p className="verdict__note">
          {fill(t("accepted.pageSummary"), {
            accepted: verdict.accepted,
            warnings: verdict.warnings,
          })}
        </p>
      )}
    </div>
  );
}
