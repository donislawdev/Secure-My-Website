import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import en from "../../../resources/en.json";
import { isReport, isReportComparison, probeResultKey } from "./model";
import { isLiveAudit } from "./observedSettings";
import type { ObservedSettings } from "./observedSettings";
import type { Report, ReportComparison, StatusFilter } from "./model";
import type { Language } from "./useReportExport";

export type Authentication = "none" | "bearer";

export function useAudit(exporting: boolean) {
  const [url, setUrl] = useState("");
  const [probeHttp3, setProbeHttp3] = useState(false);
  const [authentication, setAuthentication] = useState<Authentication>("none");
  const tokenInput = useRef<HTMLInputElement>(null);
  const active = useRef(false);
  const [busy, setBusy] = useState(false);
  const [opening, setOpening] = useState(false);
  const [imported, setImported] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [initialProbeKey, setInitialProbeKey] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [settings, setSettings] = useState<ObservedSettings | null>(null);
  const [comparison, setComparison] = useState<ReportComparison | null>(null);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");

  function changeAuthentication(value: Authentication) {
    if (tokenInput.current) tokenInput.current.value = "";
    setAuthentication(value);
  }

  async function scan(event: FormEvent) {
    event.preventDefault();
    if (active.current || exporting) return;
    active.current = true;
    setError(null);
    setInitialProbeKey(null);
    setReport(null);
    setSettings(null);
    setComparison(null);
    setImported(false);
    setBusy(true);
    // Keep the secret out of React state and clear the input before invoking IPC.
    let bearerToken = authentication === "bearer" ? (tokenInput.current?.value ?? "") : null;
    if (tokenInput.current) tokenInput.current.value = "";
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const pending = invoke<unknown>("audit_url", { url, bearerToken, probeHttp3 });
      bearerToken = null;
      const result = await pending;
      if (!isLiveAudit(result)) throw "error.response";
      setReport(result.report);
      setSettings(result.settings);
      setStatusFilter("all");
    } catch (e: unknown) {
      const failure = typeof e === "object" && e !== null ? (e as Record<string, unknown>) : null;
      const key = failure?.key ?? e;
      const probe = failure?.initialOriginProbe;
      if (probe === "confirmed" || probe === "unconfirmed" || probe === "timedOut") {
        setInitialProbeKey(probeResultKey(probe));
      }
      setError(
        typeof key === "string" && key.startsWith("error.") && Object.hasOwn(en, key)
          ? key
          : "error.worker",
      );
    } finally {
      bearerToken = null;
      active.current = false;
      setBusy(false);
    }
  }

  async function openReport(language: Language, mode: "open" | "compare" = "open") {
    if (active.current || exporting) return;
    active.current = true;
    setOpening(true);
    setInitialProbeKey(null);
    setBusy(true);
    setError(null);
    // Opening a file must never transfer a token or fill a network target.
    if (tokenInput.current) tokenInput.current.value = "";
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const result = await invoke<unknown>(mode === "compare" ? "compare_report" : "open_report", {
        language,
      });
      if (result === null) return;
      if (mode === "compare") {
        if (!isReportComparison(result)) throw "error.importInvalid";
        setComparison(result);
        return;
      }
      if (!isReport(result)) throw "error.importInvalid";
      setReport(result);
      setSettings(null);
      setComparison(null);
      setStatusFilter("all");
      setImported(true);
    } catch (e: unknown) {
      setError(
        typeof e === "string" && e.startsWith("error.") && Object.hasOwn(en, e)
          ? e
          : "error.importRead",
      );
    } finally {
      active.current = false;
      setOpening(false);
      setBusy(false);
    }
  }

  return {
    url,
    probeHttp3,
    setProbeHttp3,
    setUrl,
    authentication,
    changeAuthentication,
    tokenInput,
    busy,
    opening,
    imported,
    openReport,
    error,
    initialProbeKey,
    report,
    settings,
    comparison,
    closeComparison: () => setComparison(null),
    statusFilter,
    setStatusFilter,
    scan,
  };
}
