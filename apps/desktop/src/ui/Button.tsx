import type { ReactNode } from "react";
import { Icon, type IconName } from "./Icon";
import { Spinner } from "./Spinner";
import "./button.css";

export type ButtonVariant = "primary" | "secondary" | "quiet";

/**
 * The one button of the application. A new look is a variant or a size here,
 * never a copied button elsewhere.
 */
export function Button({
  children,
  variant = "secondary",
  size = "regular",
  icon,
  busy = false,
  disabled = false,
  pressed,
  type = "button",
  describedBy,
  controls,
  expanded,
  onClick,
}: {
  children: ReactNode;
  variant?: ButtonVariant | undefined;
  size?: "regular" | "large" | undefined;
  icon?: IconName | undefined;
  busy?: boolean | undefined;
  disabled?: boolean | undefined;
  pressed?: boolean | undefined;
  type?: "button" | "submit" | undefined;
  describedBy?: string | undefined;
  controls?: string | undefined;
  expanded?: boolean | undefined;
  onClick?: (() => void) | undefined;
}) {
  return (
    <button
      type={type}
      className={`button button--${variant} button--${size}`}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      aria-pressed={pressed}
      aria-describedby={describedBy}
      aria-controls={controls}
      aria-expanded={expanded}
      onClick={onClick}
    >
      {busy ? <Spinner /> : icon && <Icon name={icon} />}
      <span className="button__label">{children}</span>
    </button>
  );
}
