import type { ReactNode } from "react";
import "./action-row.css";

/**
 * Buttons and a short note side by side. When the row is too narrow, they wrap to
 * the next line instead of squeezing.
 */
export function ActionRow({ children }: Readonly<{ children: ReactNode }>) {
  return <div className="action-row">{children}</div>;
}
