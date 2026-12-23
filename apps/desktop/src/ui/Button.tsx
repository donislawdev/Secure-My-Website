import type { ReactNode, Ref } from "react";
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
  labelHidden = false,
  pressed,
  type = "button",
  describedBy,
  controls,
  expanded,
  chevron = false,
  buttonRef,
  onClick,
}: Readonly<{
  children: ReactNode;
  variant?: ButtonVariant | undefined;
  size?: "regular" | "large" | undefined;
  icon?: IconName | undefined;
  busy?: boolean | undefined;
  disabled?: boolean | undefined;
  /** Shows only the icon. The label still names the button for screen readers. */
  labelHidden?: boolean | undefined;
  pressed?: boolean | undefined;
  type?: "button" | "submit" | undefined;
  describedBy?: string | undefined;
  controls?: string | undefined;
  expanded?: boolean | undefined;
  /** An arrow after the label, for a button that opens a panel under itself. */
  chevron?: boolean | undefined;
  buttonRef?: Ref<HTMLButtonElement> | undefined;
  onClick?: (() => void) | undefined;
}>) {
  return (
    <button
      ref={buttonRef}
      type={type}
      className={`button button--${variant} button--${size}${labelHidden ? " button--icon" : ""}`}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      aria-pressed={pressed}
      aria-describedby={describedBy}
      aria-controls={controls}
      aria-expanded={expanded}
      onClick={onClick}
    >
      {busy ? <Spinner /> : icon && <Icon name={icon} />}
      <span className={labelHidden ? "visually-hidden" : "button__label"}>{children}</span>
      {chevron && <Icon name={expanded ? "chevronUp" : "chevronDown"} />}
    </button>
  );
}
