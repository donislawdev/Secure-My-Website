import { fill, type Translate } from "./i18n.ts";
import { hasOnly, isErrorWithText, isOneOf, isRecord } from "./savedValues.ts";

/** The methods a form cannot send, in the order a report lists them. */
const methods = ["PUT", "PATCH", "DELETE"] as const;

type Result =
  | {
      kind: "allowed";
      credentials: boolean;
      /** A POST with JSON. */
      json: boolean;
      methods: (typeof methods)[number][];
    }
  | { kind: "notAllowed" | "redirect" | "rateLimited" }
  | { kind: "failed"; key: string };

/** What the address answered when asked whether another site may send changes. */
export interface Preflight {
  status: number | null;
  result: Result;
}

/** The statuses that send a browser to another address. */
export const redirects: readonly number[] = [301, 302, 303, 307, 308];

const isMethods = (value: unknown) =>
  Array.isArray(value) &&
  value.every(
    (method, at) =>
      isOneOf(method, methods) &&
      (at === 0 || methods.indexOf(value[at - 1]) < methods.indexOf(method)),
  );

function isResult(value: unknown): value is Result {
  if (!isRecord(value)) return false;
  switch (value.kind) {
    case "allowed":
      return (
        hasOnly(value, ["kind", "credentials", "json", "methods"]) &&
        typeof value.credentials === "boolean" &&
        typeof value.json === "boolean" &&
        isMethods(value.methods) &&
        (value.json || (value.methods as unknown[]).length > 0)
      );
    case "failed":
      return hasOnly(value, ["kind", "key"]) && isErrorWithText(value.key);
    default:
      return (
        hasOnly(value, ["kind"]) && isOneOf(value.kind, ["notAllowed", "redirect", "rateLimited"])
      );
  }
}

/** Mirrors Preflight::valid in Rust. */
export function isPreflight(value: unknown): value is Preflight {
  if (!isRecord(value) || !hasOnly(value, ["status", "result"]) || !isResult(value.result)) {
    return false;
  }
  const status = value.status ?? null;
  const { kind } = value.result;
  if (kind === "failed" || status === null) return kind === "failed" && status === null;
  if (typeof status !== "number" || !Number.isInteger(status)) return false;
  switch (kind) {
    case "allowed":
      return status >= 200 && status <= 299;
    case "redirect":
      return redirects.includes(status);
    case "rateLimited":
      return status === 429;
    case "notAllowed":
      return status >= 100 && status <= 599 && status !== 429 && !redirects.includes(status);
  }
}

const texts = {
  notAllowed: "corsProbe.mayNotSend",
  redirect: "corsProbe.redirect",
  rateLimited: "corsProbe.rateLimited",
} as const;

function resultText(result: Exclude<Result, { kind: "failed" }>, t: Translate) {
  if (result.kind !== "allowed") return t(texts[result.kind]);
  const what = [...(result.json ? [t("corsProbe.json")] : []), ...result.methods].join(", ");
  const key = result.credentials ? "corsProbe.maySendCredentials" : "corsProbe.maySend";
  return fill(t(key), { what });
}

/** What `origin` was told. */
export function preflightText({ status, result }: Preflight, origin: string, t: Translate) {
  return result.kind === "failed"
    ? fill(t("corsProbe.noAnswer"), { origin, reason: t(result.key) })
    : fill(t("corsProbe.answer"), { origin, result: resultText(result, t), status: status ?? "" });
}
