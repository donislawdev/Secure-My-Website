import type { ReactNode } from "react";
import "./facts.css";

export interface Fact {
  key: string;
  label: string;
  value: ReactNode;
  /** Values copied from the response, set in the data typeface. */
  data?: boolean | undefined;
}

/**
 * Label and value pairs. "grid" lines labels up in a column, "strip" lays the
 * pairs side by side with the label above its value and wraps when space runs out.
 */
export function Facts({
  facts,
  layout = "grid",
}: Readonly<{
  facts: readonly Fact[];
  layout?: "grid" | "strip" | undefined;
}>) {
  return (
    <dl className={`facts facts--${layout}`}>
      {facts.map((fact) => (
        <div className="facts__item" key={fact.key}>
          <dt className="facts__label">{fact.label}</dt>
          <dd className={fact.data ? "facts__value facts__value--data" : "facts__value"}>
            {fact.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}
