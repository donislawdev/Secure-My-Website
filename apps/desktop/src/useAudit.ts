import { useRef, useState } from "react";
import type { SubmitEvent } from "react";
import { Channel, invoke, isTauri } from "@tauri-apps/api/core";
import { probeResultKey } from "./model.ts";
import { isScanComparison, isScanRun, type ScanProgress } from "./scan.ts";
import type { Language } from "./i18n.ts";
import { isErrorWithText, isRecord } from "./savedValues.ts";
import { useAuditForm } from "./useAuditForm.ts";
import { useAuditResult } from "./useAuditResult.ts";

/** What the window is busy with: nothing, a report being opened, or a scan. */
export type AuditRun =
  | { kind: "idle" }
  | { kind: "opening" }
  | {
      kind: "scanning";
      /** A performance.now() time, for the clock while the scan waits. */
      startedAt: number;
      progress: ScanProgress | null;
      /** The scan ends after the address it is checking. */
      stopping: boolean;
    };

/** Why the last action did not work, and what the first address answered then. */
export interface AuditFailure {
  key: string;
  probeKey: string | null;
}

const errorKey = (value: unknown, fallback: string) => (isErrorWithText(value) ? value : fallback);

/** Why a scan did not start, with the address it is about. */
function scanFailure(error: unknown): AuditFailure & { index: number } {
  const { key, index, initialOriginProbe: probe } = isRecord(error) ? error : { key: error };
  const answered = probe === "confirmed" || probe === "unconfirmed" || probe === "timedOut";
  return {
    key: errorKey(key, "error.worker"),
    probeKey: answered ? probeResultKey(probe) : null,
    /** Not an address of the scan when the failure is about none of them. */
    index: typeof index === "number" ? index : -1,
  };
}

/**
 * The form, the result it gave and what runs between them. One thing runs at a time:
 * a scan or the opening of a report.
 */
export function useAudit(exporting: boolean) {
  const form = useAuditForm();
  const result = useAuditResult();
  const active = useRef(false);
  const [run, setRun] = useState<AuditRun>({ kind: "idle" });
  const [failure, setFailure] = useState<AuditFailure | null>(null);

  function begin(next: AuditRun) {
    active.current = true;
    setRun(next);
    setFailure(null);
    form.markInvalid(null);
  }

  function end() {
    active.current = false;
    setRun({ kind: "idle" });
  }

  /** Changes a running scan, and nothing once it ended. */
  const update = (change: { progress: ScanProgress } | { stopping: true }) =>
    setRun((now) => (now.kind === "scanning" ? { ...now, ...change } : now));

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (active.current || exporting) return;
    const sent = form.filled;
    if (sent.length === 0) return;
    begin({ kind: "scanning", startedAt: performance.now(), progress: null, stopping: false });
    result.clear();
    let bearerToken = form.takeToken();
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const onProgress = new Channel<ScanProgress>();
      onProgress.onmessage = (progress) => update({ progress });
      const { probeHttp3, preloadList, exposedFiles, ownPaths } = form;
      const pending = invoke<unknown>("audit_scan", {
        urls: sent.map((row) => row.url),
        bearerToken,
        choices: {
          probeHttp3,
          preloadList,
          exposedFiles,
          ownPaths: exposedFiles && ownPaths.paths.length > 0 ? ownPaths.paths : null,
        },
        onProgress,
      });
      bearerToken = null;
      const scan = await pending;
      if (!isScanRun(scan)) throw "error.response";
      result.show(scan, false);
    } catch (e: unknown) {
      const { index, ...reason } = scanFailure(e);
      setFailure(reason);
      form.markInvalid(sent[index]?.position ?? null);
    } finally {
      bearerToken = null;
      end();
    }
  }

  /** The scan finishes the address it is checking, then records the rest as stopped. */
  function stop() {
    if (run.kind !== "scanning" || run.stopping || !isTauri()) return;
    update({ stopping: true });
    void invoke("stop_scan");
  }

  async function openReport(language: Language, mode: "open" | "compare" = "open") {
    if (active.current || exporting) return;
    begin({ kind: "opening" });
    // Opening a file must never transfer a token or fill a network target.
    form.clearToken();
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const command = mode === "compare" ? "compare_report" : "open_report";
      const opened = await invoke<unknown>(command, { language });
      if (opened === null) return;
      if (mode === "compare") {
        if (!isScanComparison(opened)) throw "error.importInvalid";
        result.compare(opened);
        return;
      }
      if (!isScanRun(opened)) throw "error.importInvalid";
      result.show(opened, true);
    } catch (e: unknown) {
      setFailure({ key: errorKey(e, "error.importRead"), probeKey: null });
    } finally {
      end();
    }
  }

  return {
    form,
    result,
    run,
    busy: run.kind !== "idle",
    failure,
    submit,
    stop,
    openReport,
    openOwnPaths: async (language: Language) => {
      if (!active.current) await form.ownPaths.open(language);
    },
  };
}

export type Audit = ReturnType<typeof useAudit>;
