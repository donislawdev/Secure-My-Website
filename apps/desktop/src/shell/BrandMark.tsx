import mark from "../../../../resources/brand-mark.json" with { type: "json" };
import "./brand.css";

/**
 * The product mark: a padlock whose keyhole is the bean of the owner's other
 * applications. The geometry is shared with the HTML report through
 * resources/brand-mark.json; its colours come from the palette.
 */
export function BrandMark() {
  return (
    <svg className="brand-mark" viewBox={mark.viewBox} aria-hidden="true" focusable="false">
      <path className="brand-mark__shackle" d={mark.shackle} />
      <path className="brand-mark__body" d={mark.body} />
      <path className="brand-mark__bean" d={mark.bean} />
    </svg>
  );
}
