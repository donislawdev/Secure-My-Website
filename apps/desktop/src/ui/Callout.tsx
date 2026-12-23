import type { ReactNode } from "react";
import { Icon, type IconName } from "./Icon";
import "./callout.css";

/**
 * A message about the result or an operation. The tone is carried by an icon
 * and the text as well as by colour.
 */
export type CalloutTone = "neutral" | "caution" | "error";

const icons: Record<CalloutTone, IconName> = {
  neutral: "info",
  caution: "alert",
  error: "stop",
};

export function Callout({
  tone = "neutral",
  title,
  children,
  role,
}: Readonly<{
  tone?: CalloutTone | undefined;
  title?: ReactNode | undefined;
  children?: ReactNode | undefined;
  role?: "alert" | "status" | undefined;
}>) {
  return (
    <div className={`callout callout--${tone}`} role={role}>
      <span className="callout__icon">
        <Icon name={icons[tone]} />
      </span>
      <div className="callout__content">
        {title && <p className="callout__title">{title}</p>}
        {children}
      </div>
    </div>
  );
}
