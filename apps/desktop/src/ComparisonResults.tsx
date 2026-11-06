import type { ReportComparison, ResponseContext } from "./model";

type Translate = (key: string) => string;

function context(value: ResponseContext, t: Translate) {
  return t("compare.context")
    .replace("{status}", String(value.httpStatus))
    .replace("{auth}", t(`auth.${value.authentication}`))
    .replace("{count}", String(value.redirectsFollowed))
    .replace("{redirect}", t(value.redirectStopped ? "compare.stopped" : "compare.finished"))
    .replace("{origin}", () => value.origin);
}

const sides = ["first", "second"] as const;

export function ComparisonResults({ result, t }: { result: ReportComparison; t: Translate }) {
  return (
    <section className="results" aria-labelledby="comparison-title">
      <h2 id="comparison-title">{t("compare.title")}</h2>
      <p className="notice">{t("import.notice")}</p>
      <p>{t("compare.scope")}</p>
      {sides.map((side) => (
        <p key={side}>
          <strong>{t(`compare.${side}`)}</strong>
          <br />
          {context(result[side], t)}
          <br />
          {t("protocol.response")} · {result[side].httpVersion ?? t("protocol.unrecorded")}
        </p>
      ))}
      {result.contextDiffers && <p className="notice">{t("compare.differentContext")}</p>}
      <p role="status">
        {result.changes.length === 0
          ? t("compare.noChanges")
          : t("compare.changed").replace("{count}", String(result.changes.length))}
      </p>
      <div className="finding-list">
        {result.changes.map((change) => (
          <details className="finding" key={change.first.id}>
            <summary>
              <span className="finding-title">{t(change.first.titleKey)}</span>
              <span>
                {t(`status.${change.first.status}`)} → {t(`status.${change.second.status}`)}
              </span>
              <span className="disclosure" aria-hidden="true">
                ⌄
              </span>
            </summary>
            {sides.map((side) => (
              <p key={side}>
                <strong>
                  {t(`compare.${side}`)} · {t(`status.${change[side].status}`)}
                </strong>
                <br />
                {t(change[side].detailKey)}
                <br />
                <strong>{t("finding.nextStep")}</strong>
                <br />
                {t(change[side].guidanceKey)}
              </p>
            ))}
          </details>
        ))}
      </div>
    </section>
  );
}
