import markUrl from "../../../../resources/brand-mark.svg";
import "./brand.css";

/**
 * The product mark: a peanut in its shell. It is the small drawing of the
 * application icon, shared with the HTML report through resources/brand-mark.svg.
 * It sits beside the product name, so it is decoration and says nothing to a
 * screen reader.
 */
export function BrandMark() {
  return <img className="brand-mark" src={markUrl} alt="" />;
}
