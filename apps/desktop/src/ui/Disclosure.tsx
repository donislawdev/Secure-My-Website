import type { ReactNode } from "react";
import { Icon } from "./Icon";
import "./disclosure.css";

/**
 * A part of a screen that most readers can skip, folded under one line that says
 * what is inside. It is a native details element, so it opens with the keyboard and
 * a screen reader says whether it is open. Without `open` it keeps its own state.
 * With `open` and `onToggle` the parent decides, for example to open it from
 * elsewhere on the screen.
 */
export function Disclosure({
  summary,
  look = "link",
  open,
  onToggle,
  children,
}: Readonly<{
  summary: ReactNode;
  /** "link" for a line inside a section, "heading" for a group of a list. */
  look?: "link" | "heading" | undefined;
  open?: boolean | undefined;
  onToggle?: ((open: boolean) => void) | undefined;
  children: ReactNode;
}>) {
  return (
    <details
      className={`disclosure disclosure--${look}`}
      open={open}
      onToggle={onToggle && ((event) => onToggle(event.currentTarget.open))}
    >
      <summary className="disclosure__summary">
        <span className="disclosure__chevron disclosure__chevron--closed">
          <Icon name="chevronRight" />
        </span>
        <span className="disclosure__chevron disclosure__chevron--open">
          <Icon name="chevronDown" />
        </span>
        {summary}
      </summary>
      <div className="disclosure__body">{children}</div>
    </details>
  );
}
