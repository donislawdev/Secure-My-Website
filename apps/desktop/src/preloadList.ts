import { isSavedName, levels } from "./domainName.ts";
import { factRow, type FactRow } from "./factRow.ts";
import type { Translate } from "./i18n.ts";
import { hasOnly, isErrorWithText, isRecord } from "./savedValues.ts";

/** What hstspreload.org said about a host. */
export interface PreloadList {
  host: string;
  end:
    /** `domain` is the host or a parent domain that covers it. */
    | { kind: "listed"; domain: string; removable: boolean }
    | { kind: "failed"; key: string }
    | { kind: (typeof bare)[number] };
}

/** Ends that carry nothing more. */
const bare = ["leaving", "pending", "notListed", "notPublic"] as const;

function isEnd(end: unknown, host: string) {
  if (!isRecord(end)) return false;
  switch (end.kind) {
    case "listed":
      return (
        hasOnly(end, ["kind", "domain", "removable"]) &&
        typeof end.domain === "string" &&
        levels(host).includes(end.domain) &&
        typeof end.removable === "boolean" &&
        // The service tells only about the host itself whether it may be removed.
        (!end.removable || end.domain === host)
      );
    case "failed":
      return hasOnly(end, ["kind", "key"]) && isErrorWithText(end.key);
    default:
      return hasOnly(end, ["kind"]) && bare.some((kind) => kind === end.kind);
  }
}

export function isPreloadList(value: unknown): value is PreloadList {
  if (!isRecord(value)) return false;
  const { host, end } = value;
  return hasOnly(value, ["host", "end"]) && isSavedName(host) && isEnd(end, host);
}

export function preloadListRows({ host, end }: PreloadList, t: Translate): FactRow[] {
  const asked = factRow("preloadList.asked", host, t);
  switch (end.kind) {
    case "listed":
      return [asked, factRow("preloadList.listed", end.domain, t)];
    case "failed":
      return [asked, factRow("preloadList.result", t(end.key), t)];
    case "leaving":
    case "pending":
    case "notListed":
      return [asked];
    case "notPublic":
      return [];
  }
}
