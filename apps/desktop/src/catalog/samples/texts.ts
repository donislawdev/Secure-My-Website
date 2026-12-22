import en from "../../../../../resources/en.json";
import pl from "../../../../../resources/pl.json";
import type { Language } from "../../i18n.ts";

const texts: Record<Language, Record<string, string>> = { en, pl };

/** The longest text of a group, such as "error.", so every place is seen at its fullest. */
export const longest = (language: Language, prefix: string): string =>
  Object.entries(texts[language])
    .filter(([key]) => key.startsWith(prefix))
    .reduce((a, [, value]) => (value.length > a.length ? value : a), "");

export const longOrigin = `https://${"very-long-subdomain-name.".repeat(8)}example.test:65535`;
