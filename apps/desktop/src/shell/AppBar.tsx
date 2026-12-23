import type { ReactNode } from "react";
import { BrandMark } from "./BrandMark";
import { Select } from "../ui/Form";
import { languages, type Language, type Translate } from "../i18n.ts";
import "./shell.css";

/** The strip across the top of the window: the product and the actions that apply everywhere. */
export function AppBar({
  language,
  onLanguage,
  locked,
  actions,
  t,
}: Readonly<{
  language: Language;
  onLanguage: (language: Language) => void;
  locked: boolean;
  actions: ReactNode;
  t: Translate;
}>) {
  return (
    <header className="app-bar">
      <div className="app-bar__brand">
        <BrandMark />
        <span className="app-bar__name">{t("app.name")}</span>
      </div>
      <div className="app-bar__actions">
        {actions}
        <Select<Language>
          id="language"
          label={t("app.language")}
          value={language}
          disabled={locked}
          options={languages.map((value) => ({ value, label: t(`language.${value}`) }))}
          onChange={onLanguage}
        />
      </div>
    </header>
  );
}

/** The scrolling page under the bar, centred and limited to a readable width. */
export function Page({ children, label }: Readonly<{ children: ReactNode; label: string }>) {
  return (
    <main className="page" aria-label={label}>
      <div className="page__content">{children}</div>
    </main>
  );
}
