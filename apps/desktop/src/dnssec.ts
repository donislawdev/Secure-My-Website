import { isSavedName, levels } from "./domainName.ts";
import { factRow, type FactRow } from "./factRow.ts";
import type { Translate } from "./i18n.ts";
import { hasOnly, isRecord } from "./savedValues.ts";

/** The numbers of the keys in one place, or null when the DNS servers did not say. */
type Keys = number[] | null;

/** Whether the DNS of a domain is signed. */
export interface Dnssec {
  domain: string;
  end:
    /** The keys the domain above names, and the ones the domain has. */
    | { kind: "asked"; parent: Keys; own: Keys; matches: boolean }
    /** An unsigned site under a name many sites share. */
    | { kind: "shared"; suffix: string }
    | { kind: "notPublic" };
}

/** Mirrors MAX_KEYS in dnssec.rs. */
const maxKeys = 10;

/** Numbers of 16 bits, each larger than the one before. */
const isKeys = (value: unknown): value is Keys =>
  value === null ||
  (Array.isArray(value) &&
    value.length <= maxKeys &&
    value.every(
      (key, at) =>
        Number.isInteger(key) && key >= 0 && key <= 0xffff && (at === 0 || value[at - 1] < key),
    ));

function isEnd(end: unknown, domain: string) {
  if (!isRecord(end)) return false;
  switch (end.kind) {
    case "asked": {
      const { matches } = end;
      const [parent, own] = [end.parent ?? null, end.own ?? null];
      return (
        hasOnly(end, ["kind", "parent", "own", "matches"]) &&
        isKeys(parent) &&
        isKeys(own) &&
        typeof matches === "boolean" &&
        (!matches || (Boolean(parent?.length) && Boolean(own?.length)))
      );
    }
    case "shared":
      return (
        hasOnly(end, ["kind", "suffix"]) &&
        typeof end.suffix === "string" &&
        levels(domain).slice(1).includes(end.suffix)
      );
    default:
      return hasOnly(end, ["kind"]) && end.kind === "notPublic";
  }
}

export function isDnssec(value: unknown): value is Dnssec {
  if (!isRecord(value)) return false;
  const { domain, end } = value;
  return hasOnly(value, ["domain", "end"]) && isSavedName(domain) && isEnd(end, domain);
}

function keysText(keys: Keys | undefined, t: Translate) {
  if (!keys) return t("dnssec.notRead");
  return keys.length > 0 ? keys.join(", ") : t("dnssec.none");
}

export function dnssecRows({ domain, end }: Dnssec, t: Translate): FactRow[] {
  const asked = factRow("dnssec.domain", domain, t);
  switch (end.kind) {
    case "asked":
      return [
        asked,
        factRow("dnssec.parent", keysText(end.parent, t), t),
        factRow("dnssec.own", keysText(end.own, t), t),
      ];
    case "shared":
      return [asked, factRow("dnssec.suffix", end.suffix, t)];
    case "notPublic":
      return [];
  }
}
