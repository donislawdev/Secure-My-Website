import { useCallback, useRef, useState, type SubmitEvent } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import type { Language } from "./i18n.ts";
import type { Audit } from "./useAudit";
import {
  isPageChoice,
  pagesError,
  selectedAddresses,
  suggestedSelection,
  toggled,
  type PageChoice,
  type PagesError,
  type Selection,
} from "./pages.ts";

/** What the search for pages is doing or has found. */
export type PageSearchStatus =
  | { kind: "idle" }
  | { kind: "searching"; address: string }
  | { kind: "choosing" }
  | { kind: "error"; error: PagesError }
  | { kind: "found"; choice: PageChoice };

const noSelection: Selection = new Set();

/**
 * Finds pages in the links and sitemaps of a site or in a file, and puts the chosen ones in the
 * address fields. The backend searches and reads. Nothing found is checked until the
 * user starts a scan.
 */
export function usePageSearch(audit: Audit, language: Language) {
  const active = useRef(false);
  const [open, setOpen] = useState(false);
  // Counts the openings, so each one brings the section into view once.
  const [revealId, setRevealId] = useState(0);
  const [site, setSite] = useState("");
  const [status, setStatus] = useState<PageSearchStatus>({ kind: "idle" });
  const [stopping, setStopping] = useState(false);
  const [filter, setFilter] = useState("");
  const [selection, setSelection] = useState<Selection>(noSelection);
  const busy = status.kind === "searching" || status.kind === "choosing";

  /** Opens the section with the first address of the form as the site to search. */
  function show() {
    if (open) return;
    if (site.trim() === "") {
      setSite(audit.form.targets.find((row) => row.url.trim() !== "")?.url.trim() ?? "");
    }
    setOpen(true);
    setRevealId((id) => id + 1);
  }

  function close() {
    if (active.current) return;
    setOpen(false);
    setStatus({ kind: "idle" });
    setSelection(noSelection);
    setFilter("");
  }

  function showFound(choice: PageChoice) {
    setStatus({ kind: "found", choice });
    setSelection(suggestedSelection(choice));
    setFilter("");
  }

  /** Runs one backend call. A cancelled dialog gives back what was shown before. */
  async function run(next: PageSearchStatus, call: () => Promise<unknown>, fallback: string) {
    if (active.current || audit.busy) return;
    active.current = true;
    const before = status;
    setStatus(next);
    setStopping(false);
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const result = await call();
      if (result === null) {
        setStatus(before);
        return;
      }
      if (!isPageChoice(result)) throw "error.response";
      showFound(result);
    } catch (e: unknown) {
      setStatus({ kind: "error", error: pagesError(e, fallback) });
    } finally {
      active.current = false;
      setStopping(false);
    }
  }

  function submitSearch(event: SubmitEvent) {
    event.preventDefault();
    const address = site.trim();
    if (address === "") return;
    void run(
      { kind: "searching", address },
      () => invoke<unknown>("find_pages", { input: address }),
      "error.worker",
    );
  }

  function openFile() {
    void run(
      { kind: "choosing" },
      () => invoke<unknown>("open_pages_file", { language }),
      "pages.fileRead",
    );
  }

  /** Ends the search at once. The pages found so far are not kept. */
  function stop() {
    if (status.kind !== "searching" || stopping || !isTauri()) return;
    setStopping(true);
    void invoke("stop_scan");
  }

  /** Always the same function, so a key pressed elsewhere does not draw the list again. */
  const toggle = useCallback(
    (index: number, on: boolean) => setSelection((now) => toggled(now, index, on)),
    [],
  );

  /** Puts the chosen pages in the address fields in place of the addresses there. */
  function use() {
    if (status.kind !== "found" || selection.size === 0) return;
    audit.form.loadAddresses(selectedAddresses(status.choice, selection));
    close();
  }

  return {
    open,
    revealId,
    show,
    close,
    site,
    setSite,
    canSearch: site.trim() !== "",
    status,
    busy,
    stopping,
    submitSearch,
    openFile,
    stop,
    filter,
    setFilter,
    selection,
    toggle,
    selectSuggested: () => {
      if (status.kind === "found") setSelection(suggestedSelection(status.choice));
    },
    clearSelection: () => setSelection(noSelection),
    use,
  };
}

export type PageSearch = ReturnType<typeof usePageSearch>;
