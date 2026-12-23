import { useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { WriteBugReport } from "./bugReport.ts";
import type { Language } from "./i18n.ts";

/** Asks the engine for a bug report in the language of the window. */
export function useBugReports(language: Language): WriteBugReport {
  return useCallback(
    async (entry, check) => {
      const report = await invoke<unknown>("bug_report", { entry, check, language });
      if (typeof report !== "string") throw new Error("error.bugReport");
      return report;
    },
    [language],
  );
}
