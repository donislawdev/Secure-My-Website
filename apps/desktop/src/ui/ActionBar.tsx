import type { ReactNode } from "react";
import "./action-bar.css";

/**
 * The end of a form or a section: a line, a short note on the left and the actions
 * on the right, with the main action last. Every form ends with one, so the main
 * action is always found in the same place.
 */
export function ActionBar({
  note,
  noteId,
  children,
}: Readonly<{
  note?: ReactNode | undefined;
  noteId?: string | undefined;
  children: ReactNode;
}>) {
  return (
    <div className="action-bar">
      {note && (
        <div className="action-bar__note" id={noteId}>
          {note}
        </div>
      )}
      <div className="action-bar__actions">{children}</div>
    </div>
  );
}
