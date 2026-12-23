import { useRef, useState } from "react";
import { addressRows, type AddressRow } from "./addressRows.ts";
import type { Authentication, ScanProject } from "./project.ts";
import { useOwnPaths } from "./useOwnPaths.ts";

/** What the user fills in before a scan. Nothing here sends anything. */
export function useAuditForm() {
  // One factory for the life of the window, so row keys stay unique.
  const [rows] = useState(addressRows);
  const [targets, setTargets] = useState<AddressRow[]>(rows.initial);
  const [pasteTruncated, setPasteTruncated] = useState(false);
  // The row an error is about, counted from one.
  const [invalidPosition, setInvalidPosition] = useState<number | null>(null);
  // Counts the addresses put in from a result below, so each one brings the form into view.
  const [revealId, setRevealId] = useState(0);
  const [authentication, setAuthentication] = useState<Authentication>("none");
  // The token stays in its field and never reaches React state.
  const tokenInput = useRef<HTMLInputElement>(null);
  const [probeHttp3, setProbeHttp3] = useState(false);
  // These two are turned on for each run, never saved, and off again when a project
  // fills the form.
  const [preloadList, setPreloadList] = useState(false);
  const [exposedFiles, setExposedFiles] = useState(false);
  const ownPaths = useOwnPaths();

  function editTargets(next: AddressRow[], truncated = false) {
    setTargets(next);
    setPasteTruncated(truncated);
  }

  function clearToken() {
    if (tokenInput.current) tokenInput.current.value = "";
  }

  /** Puts addresses in the fields in place of the ones there. */
  function loadAddresses(urls: readonly string[]) {
    editTargets(rows.from(urls));
    setInvalidPosition(null);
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
      editTargets(pasted.rows, pasted.truncated);
      return true;
    },
    pasteTruncated,
    /** The rows to send. Empty ones are left out, and positions still count the rows on screen. */
    filled: rows.filled(targets),
    loadAddresses,
    /** Puts an address in the field of the one it takes the place of. Nothing is sent. */
    replaceAddress: (old: string, url: string) => {
      const next = rows.replace(targets, old, url);
      editTargets(next ?? targets, next === null);
      setInvalidPosition(null);
      setRevealId((id) => id + 1);
    },
    revealId,
    invalidPosition,
    /** Marks the row an error is about, counted from one, or clears the mark. */
    markInvalid: setInvalidPosition,

    authentication,
    changeAuthentication: (value: Authentication) => {
      clearToken();
      setAuthentication(value);
    },
    tokenInput,
    clearToken,
    /** The token to send, or null without one. The field is empty afterwards. */
    takeToken: () => {
      const token = authentication === "bearer" ? (tokenInput.current?.value ?? "") : null;
      clearToken();
      return token;
    },

    probeHttp3,
    setProbeHttp3,
    preloadList,
    setPreloadList,
    exposedFiles,
    setExposedFiles,
    ownPaths,

    /** Fills the form from a project. Nothing is sent, and the token field starts empty. */
    loadProject: (project: ScanProject) => {
      clearToken();
      loadAddresses(project.addresses);
      setAuthentication(project.authentication);
      setProbeHttp3(project.probeHttp3);
      setPreloadList(false);
      setExposedFiles(false);
      ownPaths.clear();
    },
  };
}

export type AuditForm = ReturnType<typeof useAuditForm>;
