import { useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import type { Language } from "./i18n.ts";
import {
  isOwnPathsChoice,
  ownPathsError,
  type OwnPathsChoice,
  type OwnPathsError,
} from "./exposedFiles/ownPaths.ts";

/** The paths the user added from a file: none yet, a file being chosen, a list, or why the file failed. */
export type OwnPathsState =
  | { kind: "none" }
  | { kind: "opening" }
  | { kind: "loaded"; choice: OwnPathsChoice }
  | { kind: "error"; error: OwnPathsError };

/** The paths the user adds to the exposed files. Sent only with them and never saved. */
export function useOwnPaths() {
  const [state, setState] = useState<OwnPathsState>({ kind: "none" });

  /**
   * Reads a file of paths chosen in a dialog. Nothing is sent. Cancelling keeps
   * the list there was, and a file that fails replaces it with the reason.
   */
  async function open(language: Language) {
    if (state.kind === "opening") return;
    const before = state;
    setState({ kind: "opening" });
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const result = await invoke<unknown>("open_own_paths", { language });
      if (result === null) {
        setState(before);
        return;
      }
      if (!isOwnPathsChoice(result)) throw "error.response";
      setState({ kind: "loaded", choice: result });
    } catch (e: unknown) {
      setState({ kind: "error", error: ownPathsError(e, "error.ownPathsRead") });
    }
  }

  return {
    state,
    /** The paths read, none when there is no list. */
    paths: state.kind === "loaded" ? state.choice.paths : [],
    open,
    clear: () => setState({ kind: "none" }),
  };
}
