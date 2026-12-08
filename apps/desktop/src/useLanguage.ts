import { useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import type { Language } from "./i18n.ts";
import { serialSaver } from "./language.ts";

/**
 * The language of the window, remembered for the next start. A choice that could
 * not be saved is never silent: `notSaved` stays true until a later choice is saved.
 * A browser preview has no settings file and saves nothing.
 */
export function useLanguage(initial: Language) {
  const [language, setLanguage] = useState(initial);
  const [notSaved, setNotSaved] = useState(false);
  const [save] = useState(() =>
    serialSaver(
      (next) => invoke("save_language", { language: next }),
      (saved) => setNotSaved(!saved),
    ),
  );

  function choose(next: Language) {
    setLanguage(next);
    if (isTauri()) void save(next);
  }

  return { language, choose, notSaved };
}
