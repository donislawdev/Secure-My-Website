import { useEffect, useRef, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import type { Language } from "./i18n.ts";
import type { useAudit } from "./useAudit";
import type { AcceptedWarningsState } from "./useAcceptedWarnings";
import { isOpenedProject, projectError, type ProjectStatus } from "./project.ts";

/**
 * Opens a project into the form and saves the form as a project. The backend shows
 * the file dialogs and checks the addresses and accepted warnings. Opening only
 * fills the form.
 */
export function useProjectFile(
  audit: ReturnType<typeof useAudit>,
  accepted: AcceptedWarningsState,
  language: Language,
) {
  const active = useRef(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<ProjectStatus>({ kind: "hint" });
  const scanning = audit.busy && !audit.opening;

  // A new scan makes what the line said about the form out of date.
  useEffect(() => {
    if (scanning) setStatus({ kind: "hint" });
  }, [scanning]);

  function begin(kind: "opening" | "saving") {
    if (active.current || audit.busy) return false;
    active.current = true;
    setBusy(true);
    setStatus({ kind });
    return true;
  }

  function end() {
    active.current = false;
    setBusy(false);
  }

  async function open() {
    if (!begin("opening")) return;
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const result = await invoke<unknown>("open_project", { language });
      if (result === null) {
        setStatus({ kind: "hint" });
        return;
      }
      if (!isOpenedProject(result)) throw "error.projectRead";
      audit.loadProject(result.project);
      accepted.load(result.project.acceptedWarnings);
      setStatus({
        kind: "opened",
        fileName: result.fileName,
        bearer: result.project.authentication === "bearer",
      });
    } catch (e: unknown) {
      const error = projectError(e, "error.projectRead");
      setStatus({
        kind: "error",
        error,
        ...(error.index !== undefined && {
          address: { position: error.index + 1, source: "file" },
        }),
        ...(error.accepted !== undefined && {
          accepted: { position: error.accepted + 1, source: "file" },
        }),
      });
    } finally {
      end();
    }
  }

  async function save() {
    const request = audit.projectRequest();
    if (request.rows.length === 0 || !begin("saving")) return;
    audit.markInvalid(null);
    accepted.markInvalid(null);
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const saved = await invoke<unknown>("save_project", {
        language,
        urls: request.rows.map((row) => row.url),
        bearer: request.bearer,
        probeHttp3: request.probeHttp3,
        accepted: accepted.list,
      });
      if (saved === null) {
        setStatus({ kind: "cancelled" });
        return;
      }
      if (typeof saved !== "string") throw "error.projectWrite";
      setStatus({ kind: "saved", fileName: saved, bearer: request.bearer });
    } catch (e: unknown) {
      const error = projectError(e, "error.projectWrite");
      // The backend counts only the filled rows. The mark names the row on screen.
      const row = error.index === undefined ? undefined : request.rows[error.index];
      if (row) audit.markInvalid(row.position);
      const item = error.accepted;
      if (item !== undefined && item < accepted.list.length) accepted.markInvalid(item);
      setStatus({
        kind: "error",
        error,
        ...(row && { address: { position: row.position, source: "form" } }),
        ...(!row &&
          item !== undefined &&
          item < accepted.list.length && { accepted: { position: item + 1, source: "form" } }),
      });
    } finally {
      end();
    }
  }

  return { busy, status, open, save };
}
