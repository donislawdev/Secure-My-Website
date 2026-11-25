import type { ReactNode } from "react";
import "./tag.css";

/** A short label beside a heading, e.g. where a result came from. */
export function Tag({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: "neutral" | "accent" | undefined;
}) {
  return <span className={`tag tag--${tone}`}>{children}</span>;
}
