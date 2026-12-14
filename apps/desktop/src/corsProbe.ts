import { fill } from "./i18n.ts";
import { isWebOrigin } from "./webOrigin.ts";
import en from "../../../resources/en.json" with { type: "json" };

/** Mirrors OTHER_SITE and LOOK_ALIKE_SUFFIX in cors_probe.rs. */
export const OTHER_SITE = "https://secure-my-website.invalid";
const LOOK_ALIKE_SUFFIX = ".secure-my-website.invalid";

/** The tests, in the order they are sent. */
const TESTS = ["otherSite", "null", "prefix", "http"] as const;
export type CorsTest = (typeof TESTS)[number];

export type CorsResult =
  | { kind: "allowed"; credentials: boolean; varyOrigin: boolean }
  | { kind: "anySite" }
  | { kind: "notAllowed" }
  | { kind: "redirect" }
  | { kind: "rateLimited" }
  | { kind: "failed"; key: string };

export interface CorsAnswer {
  test: CorsTest;
  /** The Origin header as sent. */
  origin: string;
  status: number | null;
  result: CorsResult;
}

/** What the address answered to requests as other sites. */
export interface CorsProbe {
  answers: CorsAnswer[];
}

const REDIRECTS = [301, 302, 303, 307, 308];

function hasOnly(value: object, keys: readonly string[]) {
  return Object.keys(value).every((key) => keys.includes(key));
}

function isResult(value: unknown): value is CorsResult {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  switch (r.kind) {
    case "allowed":
      return (
        hasOnly(r, ["kind", "credentials", "varyOrigin"]) &&
        typeof r.credentials === "boolean" &&
        typeof r.varyOrigin === "boolean"
      );
    case "anySite":
    case "notAllowed":
    case "redirect":
    case "rateLimited":
      return hasOnly(r, ["kind"]);
    case "failed":
      return (
        hasOnly(r, ["kind", "key"]) &&
        typeof r.key === "string" &&
        r.key.startsWith("error.") &&
        Object.hasOwn(en, r.key)
      );
    default:
      return false;
  }
}

const allows = (result: CorsResult) => result.kind === "allowed" || result.kind === "anySite";

function isOrigin(test: CorsTest, origin: string): boolean {
  switch (test) {
    case "otherSite":
      return origin === OTHER_SITE;
    case "null":
      return origin === "null";
    case "prefix":
      return (
        origin.startsWith("https://") && origin.endsWith(LOOK_ALIKE_SUFFIX) && isWebOrigin(origin)
      );
    case "http":
      return origin.startsWith("http://") && isWebOrigin(origin);
  }
}

function isAnswer(value: unknown): value is CorsAnswer {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const a = value as Record<string, unknown>;
  if (
    !hasOnly(a, ["test", "origin", "status", "result"]) ||
    !TESTS.includes(a.test as CorsTest) ||
    typeof a.origin !== "string" ||
    !isOrigin(a.test as CorsTest, a.origin) ||
    !isResult(a.result)
  ) {
    return false;
  }
  const status = a.status;
  if (a.result.kind === "failed") return status === null;
  if (typeof status !== "number" || !Number.isInteger(status)) return false;
  if (a.result.kind === "redirect") return REDIRECTS.includes(status);
  if (a.result.kind === "rateLimited") return status === 429;
  if (a.result.kind === "notAllowed" && status === 429) return false;
  return status >= 100 && status <= 599 && !REDIRECTS.includes(status);
}

/** A probe the audit can produce. Mirrors CorsProbe::valid in Rust. */
export function isCorsProbe(value: unknown): value is CorsProbe {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const p = value as Record<string, unknown>;
  if (!hasOnly(p, ["answers"]) || !Array.isArray(p.answers) || !p.answers.every(isAnswer)) {
    return false;
  }
  const answers = p.answers as CorsAnswer[];
  const first = answers[0];
  return (
    first !== undefined &&
    first.test === "otherSite" &&
    answers.every(
      (answer, index) =>
        index === 0 || TESTS.indexOf(answers[index - 1]!.test) < TESTS.indexOf(answer.test),
    ) &&
    (!allows(first.result) || answers.length === 1) &&
    answers.slice(0, -1).every((answer) => answer.result.kind !== "rateLimited")
  );
}

const RESULTS = {
  anySite: "corsProbe.anySite",
  notAllowed: "corsProbe.notAllowed",
  redirect: "corsProbe.redirect",
  rateLimited: "corsProbe.rateLimited",
} as const;

/** One row for each request, then a row for the requests not sent. Mirrors display_rows in Rust. */
export function corsProbeRows(probe: CorsProbe, t: (key: string) => string) {
  const rows = probe.answers.map((answer) => {
    const key = `corsProbe.${answer.test}`;
    const result = answer.result;
    if (result.kind === "failed") {
      return {
        key,
        label: t(key),
        value: fill(t("corsProbe.noAnswer"), { origin: answer.origin, reason: t(result.key) }),
      };
    }
    const shown =
      result.kind === "allowed"
        ? result.credentials
          ? "corsProbe.allowedCredentials"
          : "corsProbe.allowed"
        : RESULTS[result.kind];
    let value = fill(t("corsProbe.answer"), {
      origin: answer.origin,
      result: t(shown),
      status: answer.status ?? "",
    });
    if (result.kind === "allowed" && !result.varyOrigin) value += ` ${t("corsProbe.noVary")}`;
    return { key, label: t(key), value };
  });
  const last = probe.answers.at(-1);
  // The http:// test is always the last one sent.
  const rest =
    probe.answers.length === 1 && last && allows(last.result)
      ? "corsProbe.restNotSent"
      : last?.result.kind === "rateLimited" && last.test !== "http"
        ? "corsProbe.restRateLimited"
        : undefined;
  if (rest) rows.push({ key: "corsProbe.rest", label: t("corsProbe.rest"), value: t(rest) });
  return rows;
}
