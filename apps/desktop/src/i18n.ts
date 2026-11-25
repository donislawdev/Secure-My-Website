import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

export const languages = ["en", "pl"] as const;
export type Language = (typeof languages)[number];
export type Translate = (key: string) => string;

const dictionaries: Record<Language, Record<string, string>> = { en, pl };

/** Resolves a resource key. A missing key falls back to English, then to a neutral error text. */
export function translator(language: Language): Translate {
  const dictionary = dictionaries[language];
  return (key) => dictionary[key] ?? dictionaries.en[key] ?? en["error.response"];
}

/**
 * Fills {name} placeholders. A function replacement keeps "$" in values literal,
 * and an unknown placeholder stays visible instead of disappearing silently.
 */
export function fill(template: string, values: Readonly<Record<string, string | number>>): string {
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.hasOwn(values, name) ? String(values[name]) : match,
  );
}
