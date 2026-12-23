import type { ReactNode } from "react";
import "./status-line.css";

/**
 * The outcome of the actions above it, in one short line. Screen readers hear a
 * change politely, or at once when it is an error.
 */
export function StatusLine({
  error = false,
  children,
}: Readonly<{
  error?: boolean | undefined;
  children: ReactNode;
}>) {
  return (
    <p
      role={error ? "alert" : "status"}
      className={error ? "status-line status-line--error" : "status-line"}
    >
      {children}
    </p>
  );
}
