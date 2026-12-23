import type { ReactNode } from "react";
import "./tag.css";

/** A short label beside a heading, e.g. where a result came from or that a warning is new. */
export function Tag({
  children,
  tone = "neutral",
}: Readonly<{
  children: ReactNode;
  tone?: "neutral" | "accent" | "caution" | undefined;
}>) {
  return <span className={`tag tag--${tone}`}>{children}</span>;
}
