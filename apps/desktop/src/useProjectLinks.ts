import { useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";

/** The two pages of the project the top bar opens in the browser. */
export type ProjectPage = "source" | "support";

/**
 * The window names a page and the backend owns its address, so no text shown or
 * received in the window can make it open another one.
 */
const commands: Record<ProjectPage, string> = {
  source: "open_source_page",
  support: "open_support_page",
};

/** Why the last page did not open: the address to open by hand, or a resource key. */
export type LinkFailure = { address: string } | { key: string };

/**
 * Opens a project page in the default browser. A click that opens nothing is never
 * silent: when no browser starts, the backend returns the address and the window
 * shows it.
 */
export function useProjectLinks() {
  const [failure, setFailure] = useState<LinkFailure | null>(null);

  async function open(page: ProjectPage) {
    setFailure(null);
    if (!isTauri()) {
      setFailure({ key: "error.desktopOnly" });
      return;
    }
    try {
      await invoke(commands[page]);
    } catch (e: unknown) {
      setFailure(typeof e === "string" ? { address: e } : { key: "error.worker" });
    }
  }

  return { open, failure };
}
