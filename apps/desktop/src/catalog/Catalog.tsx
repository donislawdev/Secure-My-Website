/*
 * The component catalogue: every control and view of the window in every state
 * it can be drawn in, with the longest texts the resources hold and extreme
 * values. It is a development view reached with --component-catalog (or #catalog
 * in a browser preview). Section names below are developer-facing labels in
 * English, not product text, so they are not translation resources.
 *
 * The parts are in sections/, and what they show, such as reports and states of the
 * window, is in samples/. A new component gets its states in the section it belongs to.
 *
 * Hover and keyboard focus are real states of the real controls: they are
 * checked by pointing at and tabbing to them here, never imitated with a class.
 */
import { useMemo, useState } from "react";
import { Actions, Differences, PanelsAndHints } from "./sections/Containers";
import { Buttons, Fields, Foundations, Messages } from "./sections/Controls";
import { AcceptedWarnings, OwnPaths } from "./sections/FormParts";
import { PageFinderStates } from "./sections/PageFinderStates";
import { ResultParts } from "./sections/ResultParts";
import { Screens } from "./sections/Screens";
import { BrandMark } from "../shell/BrandMark";
import { Select } from "../ui/Form";
import { translator, type Language } from "../i18n.ts";
import "./catalog.css";

const parts = [
  Foundations,
  Buttons,
  Fields,
  Messages,
  OwnPaths,
  AcceptedWarnings,
  ResultParts,
  PanelsAndHints,
  Actions,
  Differences,
  PageFinderStates,
  Screens,
];

export default function Catalog() {
  const [language, setLanguage] = useState<Language>("en");
  const t = useMemo(() => translator(language), [language]);

  return (
    <div className="catalog">
      <header className="catalog__header">
        <BrandMark />
        <h1>Component catalogue</h1>
        <Select<Language>
          id="catalog-language"
          label={t("app.language")}
          value={language}
          options={[
            { value: "en", label: t("language.en") },
            { value: "pl", label: t("language.pl") },
          ]}
          onChange={setLanguage}
        />
      </header>

      {parts.map((Part, index) => (
        <Part key={index} t={t} language={language} />
      ))}
    </div>
  );
}
