import { useId, type ReactNode } from "react";
import "./panel.css";

/**
 * A section of a screen: a card with its own heading, optional description and
 * actions. Every group of controls or results on a screen is one of these.
 */
export function Panel({
  title,
  titleLevel = 2,
  help,
  description,
  actions,
  label,
  children,
  busy,
}: Readonly<{
  title?: ReactNode | undefined;
  titleLevel?: 1 | 2 | undefined;
  /** A Hint beside the title, for what the section is about. */
  help?: ReactNode | undefined;
  description?: ReactNode | undefined;
  actions?: ReactNode | undefined;
  label?: string | undefined;
  children?: ReactNode | undefined;
  busy?: boolean | undefined;
}>) {
  const headingId = useId();
  const Heading = titleLevel === 1 ? "h1" : "h2";
  return (
    <section
      className="panel"
      aria-labelledby={title ? headingId : undefined}
      aria-label={title ? undefined : label}
      aria-busy={busy || undefined}
    >
      {(title || actions) && (
        <header className="panel__header">
          <div className="panel__heading">
            {title && (
              <div className="panel__title-row">
                <Heading className="panel__title" id={headingId}>
                  {title}
                </Heading>
                {help}
              </div>
            )}
            {description && <p className="panel__description">{description}</p>}
          </div>
          {actions && <div className="panel__actions">{actions}</div>}
        </header>
      )}
      {children && <div className="panel__body">{children}</div>}
    </section>
  );
}
