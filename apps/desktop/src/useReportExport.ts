import { useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import en from "../../../resources/en.json";
import type { Language } from "./i18n.ts";
import type { ReportFormat } from "./exportFormats.ts";

/**
 * Saves the result on screen to a new file and keeps what happened last. A new
 * result (another `result` value) starts without a message, so a line about the
 * previous file never sits under a result it does not describe.
 */
export function useReportExport(
  language: Language,
  onBusyChange: (busy: boolean) => void,
  result: unknown,
) {
  const active = useRef(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState(false);
  const [messageFor, setMessageFor] = useState(result);
  if (messageFor !== result) {
    setMessageFor(result);
    setMessage(null);
    setError(false);
  }

  async function save(format: ReportFormat, includeToken: boolean) {
    if (active.current) return;
    active.current = true;
    setBusy(true);
    onBusyChange(true);
    setError(false);
    setMessage("export.saving");
    try {
      const saved: unknown = await invoke("export_report", { format, language, includeToken });
      if (typeof saved !== "boolean") throw "error.exportWrite";
      setMessage(saved ? "export.saved" : "export.cancelled");
    } catch (e: unknown) {
      setError(true);
      setMessage(
        typeof e === "string" && e.startsWith("error.") && Object.hasOwn(en, e)
          ? e
          : "error.exportWrite",
      );
    } finally {
      active.current = false;
      setBusy(false);
      onBusyChange(false);
    }
  }

  return { busy, message, error, save };
}
