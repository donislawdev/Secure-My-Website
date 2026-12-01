import { useState } from "react";
import { withAccepted, type AcceptedWarning } from "./accepted.ts";

/**
 * The accepted warnings of the project in the form. They change only when the user
 * accepts or removes one, or opens a project, and are written by Save project.
 */
export function useAcceptedWarnings(initial: readonly AcceptedWarning[] = []) {
  const [list, setList] = useState<AcceptedWarning[]>(() => [...initial]);
  // The item a save error is about, zero-based.
  const [invalid, setInvalid] = useState<number | null>(null);

  function change(next: AcceptedWarning[]) {
    setList(next);
    setInvalid(null);
  }

  return {
    list,
    /** Adds one in place of any that covered the same warning. */
    add: (item: AcceptedWarning) => change(withAccepted(list, item)),
    remove: (index: number) => change(list.filter((_, at) => at !== index)),
    load: change,
    invalid,
    markInvalid: setInvalid,
  };
}

export type AcceptedWarningsState = ReturnType<typeof useAcceptedWarnings>;
