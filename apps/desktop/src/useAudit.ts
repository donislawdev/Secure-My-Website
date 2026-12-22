import { useRef, useState } from "react";
import type { SubmitEvent } from "react";
import { Channel, invoke, isTauri } from "@tauri-apps/api/core";
import en from "../../../resources/en.json";
import { probeResultKey } from "./model";
import {
  isScanComparison,
  isScanRun,
  type ScanComparison,
  type ScanProgress,
  type ScanRun,
} from "./scan.ts";
import { addressRows, type AddressRow } from "./addressRows.ts";
import type { Authentication, ScanProject } from "./project.ts";
import type { Language } from "./i18n.ts";
import { comparisonSides } from "./comparisonSides.ts";
import { isRecord } from "./savedValues.ts";
import {
  isOwnPathsChoice,
  ownPathsError,
  type OwnPathsChoice,
  type OwnPathsError,
} from "./exposedFiles/ownPaths.ts";

export type { Authentication } from "./project.ts";

/** The paths the user added from a file: none yet, a file being chosen, a list, or why the file failed. */
export type OwnPathsState =
  | { kind: "none" }
  | { kind: "opening" }
  | { kind: "loaded"; choice: OwnPathsChoice }
  | { kind: "error"; error: OwnPathsError };

function errorKey(value: unknown, fallback: string): string {
  return typeof value === "string" && value.startsWith("error.") && Object.hasOwn(en, value)
    ? value
    : fallback;
}

/** Why a scan did not start: the message, what the first address answered, and the address. */
function scanFailure(error: unknown) {
  const { key, index, initialOriginProbe: probe } = isRecord(error) ? error : { key: error };
  const answered = probe === "confirmed" || probe === "unconfirmed" || probe === "timedOut";
  return {
    key: errorKey(key, "error.worker"),
    probeKey: answered ? probeResultKey(probe) : null,
    /** Not an address of the scan when the failure is about none of them. */
    index: typeof index === "number" ? index : -1,
  };
}

export function useAudit(exporting: boolean) {
  // One factory for the life of the window, so row keys stay unique.
  const [rows] = useState(addressRows);
  const [targets, setTargets] = useState<AddressRow[]>(rows.initial);
  const [pasteTruncated, setPasteTruncated] = useState(false);
  const [probeHttp3, setProbeHttp3] = useState(false);
  // Turned on for each run, never saved, and off again when a project fills the form.
  const [exposedFiles, setExposedFiles] = useState(false);
  // Sent only with exposedFiles, never saved, and cleared when a project fills the form.
  const [ownPaths, setOwnPaths] = useState<OwnPathsState>({ kind: "none" });
  const [authentication, setAuthentication] = useState<Authentication>("none");
  const tokenInput = useRef<HTMLInputElement>(null);
  const active = useRef(false);
  const [busy, setBusy] = useState(false);
  const [opening, setOpening] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  // When the running scan started, a performance.now() time, for the clock while it waits.
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const [stopping, setStopping] = useState(false);
  const [imported, setImported] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The form row an error is about, counted from one.
  const [errorPosition, setErrorPosition] = useState<number | null>(null);
  const [initialProbeKey, setInitialProbeKey] = useState<string | null>(null);
  const [scan, setScan] = useState<ScanRun | null>(null);
  const [selected, setSelected] = useState(0);
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  // Changes with every new result, so views keyed by it start fresh (closed rows).
  const [resultId, setResultId] = useState(0);

  function changeAuthentication(value: Authentication) {
    if (tokenInput.current) tokenInput.current.value = "";
    setAuthentication(value);
  }

  function showScan(result: ScanRun, fromFile: boolean) {
    setScan(result);
    setSelected(0);
    setResultId((id) => id + 1);
    setComparison(null);
    setImported(fromFile);
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (active.current || exporting) return;
    // Empty rows are left out. Positions in errors still count the rows on screen.
    const sent = rows.filled(targets);
    if (sent.length === 0) return;
    active.current = true;
    setError(null);
    setErrorPosition(null);
    setInitialProbeKey(null);
    setScan(null);
    setComparison(null);
    setImported(false);
    setProgress(null);
    setStartedAt(performance.now());
    setStopping(false);
    setBusy(true);
    // Keep the secret out of React state and clear the input before invoking IPC.
    let bearerToken = authentication === "bearer" ? (tokenInput.current?.value ?? "") : null;
    if (tokenInput.current) tokenInput.current.value = "";
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const onProgress = new Channel<ScanProgress>();
      onProgress.onmessage = setProgress;
      const pending = invoke<unknown>("audit_scan", {
        urls: sent.map((row) => row.url),
        bearerToken,
        probeHttp3,
        exposedFiles,
        ownPaths: exposedFiles && ownPaths.kind === "loaded" ? ownPaths.choice.paths : null,
        onProgress,
      });
      bearerToken = null;
      const result = await pending;
      if (!isScanRun(result)) throw "error.response";
      showScan(result, false);
    } catch (e: unknown) {
      const failure = scanFailure(e);
      setInitialProbeKey(failure.probeKey);
      setErrorPosition(sent[failure.index]?.position ?? null);
      setError(failure.key);
    } finally {
      bearerToken = null;
      active.current = false;
      setProgress(null);
      setStartedAt(null);
      setBusy(false);
    }
  }

  /** The scan finishes the address it is checking, then records the rest as stopped. */
  function stop() {
    if (!busy || opening || stopping || !isTauri()) return;
    setStopping(true);
    void invoke("stop_scan");
  }

  async function openReport(language: Language, mode: "open" | "compare" = "open") {
    if (active.current || exporting) return;
    active.current = true;
    setOpening(true);
    setInitialProbeKey(null);
    setBusy(true);
    setError(null);
    setErrorPosition(null);
    // Opening a file must never transfer a token or fill a network target.
    if (tokenInput.current) tokenInput.current.value = "";
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const result = await invoke<unknown>(mode === "compare" ? "compare_report" : "open_report", {
        language,
      });
      if (result === null) return;
      if (mode === "compare") {
        if (!isScanComparison(result)) throw "error.importInvalid";
        setComparison(result);
        return;
      }
      if (!isScanRun(result)) throw "error.importInvalid";
      showScan(result, true);
    } catch (e: unknown) {
      setError(errorKey(e, "error.importRead"));
    } finally {
      active.current = false;
      setOpening(false);
      setBusy(false);
    }
  }

  /**
   * Reads a file of paths chosen in a dialog. Nothing is sent. Cancelling keeps
   * the list there was, and a file that fails replaces it with the reason.
   */
  async function openOwnPaths(language: Language) {
    if (active.current || ownPaths.kind === "opening") return;
    const before = ownPaths;
    setOwnPaths({ kind: "opening" });
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const result = await invoke<unknown>("open_own_paths", { language });
      if (result === null) {
        setOwnPaths(before);
        return;
      }
      if (!isOwnPathsChoice(result)) throw "error.response";
      setOwnPaths({ kind: "loaded", choice: result });
    } catch (e: unknown) {
      setOwnPaths({ kind: "error", error: ownPathsError(e, "error.ownPathsRead") });
    }
  }

  /** Fills the form from a project. Nothing is sent, and the token field starts empty. */
  function loadProject(project: ScanProject) {
    if (tokenInput.current) tokenInput.current.value = "";
    setTargets(rows.from(project.addresses));
    setPasteTruncated(false);
    setAuthentication(project.authentication);
    setProbeHttp3(project.probeHttp3);
    setExposedFiles(false);
    setOwnPaths({ kind: "none" });
    setErrorPosition(null);
  }

  /** Puts chosen pages in the address fields in place of the addresses there. */
  function loadAddresses(urls: readonly string[]) {
    setTargets(rows.from(urls));
    setPasteTruncated(false);
    setErrorPosition(null);
  }

  function editTargets(next: AddressRow[]) {
    setTargets(next);
    setPasteTruncated(false);
  }

  return {
    targets,
    setTarget: (index: number, url: string) => editTargets(rows.set(targets, index, url)),
    addTarget: () => editTargets(rows.add(targets)),
    removeTarget: (index: number) => editTargets(rows.remove(targets, index)),
    /** Spreads a pasted list over rows. False leaves an ordinary paste to the field. */
    pasteTargets: (index: number, text: string) => {
      const pasted = rows.paste(targets, index, text);
      if (!pasted) return false;
      setTargets(pasted.rows);
      setPasteTruncated(pasted.truncated);
      return true;
    },
    pasteTruncated,
    canSubmit: rows.filled(targets).length > 0,
    /** What a project would save: the filled rows and the options, never the token. */
    projectRequest: () => ({
      rows: rows.filled(targets),
      bearer: authentication === "bearer",
      probeHttp3,
    }),
    loadProject,
    loadAddresses,
    /** Marks the row an error is about, counted from one, or clears the mark. */
    markInvalid: setErrorPosition,
    probeHttp3,
    setProbeHttp3,
    exposedFiles,
    setExposedFiles,
    ownPaths,
    openOwnPaths,
    removeOwnPaths: () => setOwnPaths({ kind: "none" }),
    authentication,
    changeAuthentication,
    tokenInput,
    busy,
    opening,
    progress,
    startedAt,
    stopping,
    stop,
    imported,
    openReport,
    error,
    errorPosition,
    initialProbeKey,
    scan,
    selected,
    select: setSelected,
    resultId,
    comparison,
    comparisonSides: comparisonSides(imported),
    closeComparison: () => setComparison(null),
    submit,
  };
}
