import { languages, type Language } from "./i18n.ts";

/** Whether a value names a language of the window. */
export function isLanguage(value: unknown): value is Language {
  return typeof value === "string" && (languages as readonly string[]).includes(value);
}

/**
 * The language the window opens in: the choice saved in an earlier session, else
 * the first system language the window speaks ("pl-PL" counts as "pl"), else
 * English. Only an explicit choice is saved, so a window that was never switched
 * follows the system language.
 */
export function startLanguage(saved: unknown, system: readonly string[]): Language {
  if (isLanguage(saved)) return saved;
  for (const tag of system) {
    const primary = tag.split(/[-_]/)[0]!.toLowerCase();
    if (isLanguage(primary)) return primary;
  }
  return "en";
}

/**
 * Saves choices one after another, each only when the one before it has finished,
 * so quick changes leave the last choice in the file. `report` hears after each save
 * whether it worked. The last one heard is the state of the file. A save that fails,
 * even by throwing at once, never stops the saves after it.
 */
export function serialSaver(
  save: (language: Language) => Promise<unknown>,
  report: (saved: boolean) => void,
): (language: Language) => Promise<void> {
  let queue: Promise<void> = Promise.resolve();
  return (language) => {
    queue = queue.then(async () => {
      let saved = true;
      try {
        await save(language);
      } catch {
        saved = false;
      }
      report(saved);
    });
    return queue;
  };
}
