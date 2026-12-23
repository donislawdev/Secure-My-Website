import type { ReactNode } from "react";
import { Icon } from "../ui/Icon";
import { StatusGlyph } from "./StatusGlyph";
import type { FindingStatus } from "../model.ts";
import "./checks.css";

/**
 * One row of a list of checks: status bar and glyph, a title, a line under it
 * and an optional status word, opening in place to show its body. The audit list
 * and the comparison list both draw their rows with this.
 */
export function CheckRow({
  id,
  headId,
  status,
  title,
  subtitle,
  trailing,
  open,
  onToggle,
  children,
}: Readonly<{
  id: string;
  /** The head's own id, for a row that can be opened from elsewhere. */
  headId?: string | undefined;
  status: FindingStatus;
  title: string;
  subtitle: ReactNode;
  trailing?: ReactNode;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}>) {
  return (
    <li className={`check revealed status--${status}`}>
      <button
        type="button"
        id={headId}
        className="check__head"
        aria-expanded={open}
        aria-controls={id}
        onClick={onToggle}
      >
        <span className="check__chevron">
          <Icon name={open ? "chevronDown" : "chevronRight"} />
        </span>
        <StatusGlyph status={status} />
        <span className="check__titles">
          <span className="check__title">{title}</span>
          <span className="check__subtitle">{subtitle}</span>
        </span>
        {trailing && <span className="check__status">{trailing}</span>}
      </button>
      <div className="check__body" id={id} hidden={!open}>
        {open && children}
      </div>
    </li>
  );
}
