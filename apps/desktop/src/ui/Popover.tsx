import { useId, type ReactNode } from "react";
import { Button } from "./Button";
import type { IconName } from "./Icon";
import { usePopover } from "./usePopover";
import "./popover.css";

/**
 * A button that opens a small panel of related actions under itself, for a group
 * that would crowd a header if every action had its own button. The panel gets a
 * `close` to call before an action runs.
 */
export function Popover({
  label,
  icon,
  disabled = false,
  children,
}: Readonly<{
  label: string;
  icon?: IconName | undefined;
  disabled?: boolean | undefined;
  children: (close: () => void) => ReactNode;
}>) {
  const id = useId();
  const popover = usePopover();
  return (
    <div className="popover" ref={popover.root} onBlur={popover.onBlur}>
      <Button
        icon={icon}
        disabled={disabled}
        expanded={popover.open && !disabled}
        controls={id}
        chevron
        buttonRef={popover.trigger}
        onClick={popover.toggle}
      >
        {label}
      </Button>
      {popover.open && !disabled && (
        <div className="popover__panel" id={id} ref={popover.panel}>
          {children(popover.close)}
        </div>
      )}
    </div>
  );
}
