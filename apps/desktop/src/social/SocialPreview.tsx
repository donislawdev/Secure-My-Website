import { BrandMark } from "../shell/BrandMark";
import { StatusGlyph } from "../audit/StatusGlyph";
import { translator } from "../i18n.ts";
import { exampleReport, socialPreview } from "./content.ts";
import "../../../../resources/social-tokens.css";
import "./social-preview.css";

/**
 * The social preview of the repository on GitHub, 1280 by 640 pixels, drawn by
 * the window's own components and colours. It opens at #social-preview in a
 * browser preview and is captured from there (.github/social-preview/README.md).
 * It is always English, like everything GitHub shows.
 */
export default function SocialPreview() {
  const card = socialPreview(exampleReport, translator("en"));
  const { result } = card;
  return (
    <main className="social">
      <section className="social__pitch">
        <div className="social__brand">
          <BrandMark />
          <span className="social__name">{card.name}</span>
          <span className="social__surfaces">{card.surfaces}</span>
        </div>
        <h1 className="social__headline">
          <span>{card.headline[0]}</span>
          <span className="social__accent">{card.headline[1]}</span>
        </h1>
        <p className="social__lead">{card.lead}</p>
        <ul className="social__points">
          {card.points.map((point) => (
            <li key={point.title}>
              <span>
                <strong>{point.title}</strong>
                <span className="social__detail">{point.detail}</span>
              </span>
            </li>
          ))}
        </ul>
        <p className="social__footer">
          {card.footer.map((part) => (
            <span key={part}>{part}</span>
          ))}
        </p>
      </section>
      <section className="social__result">
        <div className="social__panel">
          <p className="social__address">{result.address}</p>
          <div className="social__counters">
            {result.counters.map((counter) => (
              <span key={counter.key} className={`social__counter status--${counter.statuses[0]}`}>
                <span className="social__count">
                  {counter.statuses.map((status) => (
                    <StatusGlyph key={status} status={status} />
                  ))}
                  {counter.count}
                </span>
                <span className="social__label">{counter.label}</span>
              </span>
            ))}
          </div>
          <div className="social__bar">
            {result.bar.map((status, index) => (
              <span key={index} className={`social__segment status--${status}`} />
            ))}
          </div>
          <ul className="social__rows">
            {result.rows.map((row) => (
              <li key={row.id} className={`social__row status--${row.status}`}>
                <StatusGlyph status={row.status} />
                <span className="social__titles">
                  <span className="social__title">{row.title}</span>
                  <span className="social__observed">{row.observed}</span>
                </span>
              </li>
            ))}
          </ul>
          <p className="social__more">{result.more}</p>
        </div>
        <p className="social__caption">{card.caption}</p>
      </section>
    </main>
  );
}
