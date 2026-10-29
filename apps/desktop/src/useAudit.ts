import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import en from "../../../resources/en.json";
import { isReport } from "./model";
import type { Report } from "./model";

export type Authentication = "none" | "bearer";

export function useAudit(exporting: boolean) {
  const [url, setUrl] = useState("");
  const [authentication, setAuthentication] = useState<Authentication>("none");
  const tokenInput = useRef<HTMLInputElement>(null);
  const active = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);

  function changeAuthentication(value: Authentication) {
    if (tokenInput.current) tokenInput.current.value = "";
    setAuthentication(value);
  }

  async function scan(event: FormEvent) {
    event.preventDefault();
    if (active.current || exporting) return;
    active.current = true;
    setError(null);
    setReport(null);
    setBusy(true);
    // Keep the secret out of React state and clear the input before invoking IPC.
    let bearerToken = authentication === "bearer" ? (tokenInput.current?.value ?? "") : null;
    if (tokenInput.current) tokenInput.current.value = "";
    try {
      if (!isTauri()) throw "error.desktopOnly";
      const pending = invoke<unknown>("audit_url", { url, bearerToken });
      bearerToken = null;
      const result = await pending;
      if (!isReport(result)) throw "error.response";
      setReport(result);
    } catch (e: unknown) {
      setError(
        typeof e === "string" && e.startsWith("error.") && Object.hasOwn(en, e)
          ? e
          : "error.worker",
      );
    } finally {
      bearerToken = null;
      active.current = false;
      setBusy(false);
    }
  }

  return {
    url,
    setUrl,
    authentication,
    changeAuthentication,
    tokenInput,
    busy,
    error,
    report,
    scan,
  };
}
