import { isSavedName, levels } from "./domainName.ts";
import { factRow, listRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { hasOnly, isRecord } from "./savedValues.ts";
import en from "../../../resources/en.json" with { type: "json" };

/** The numbers of the keys in one place, or null when the DNS servers did not say. */
type Keys = number[] | null;

/** Whether the DNS of a domain is signed. */
export interface Dnssec {
  domain: string;
  end:
    /**
     * The keys the domain above names, the ones the domain has, and how the ones in both
     * places sign, by the number of the algorithm.
     */
    | { kind: "asked"; parent: Keys; own: Keys; algorithms: number[] }
    /** An unsigned site under a name many sites share. */
    | { kind: "shared"; suffix: string }
    | { kind: "notPublic" };
}

/** Mirrors MAX_KEYS in dnssec.rs. */
const maxKeys = 10;

/** Numbers up to `largest`, each larger than the one before. */
const areNumbers = (value: unknown, largest: number): value is number[] =>
  Array.isArray(value) &&
  value.length <= maxKeys &&
  value.every(
    (number, at) =>
      Number.isInteger(number) &&
      number >= 0 &&
      number <= largest &&
      (at === 0 || value[at - 1] < number),
  );

const isKeys = (value: unknown): value is Keys => value === null || areNumbers(value, 0xffff);

function isEnd(end: unknown, domain: string) {
  if (!isRecord(end)) return false;
  switch (end.kind) {
    case "asked": {
      const { algorithms } = end;
      const [parent, own] = [end.parent ?? null, end.own ?? null];
      return (
        hasOnly(end, ["kind", "parent", "own", "algorithms"]) &&
        isKeys(parent) &&
        isKeys(own) &&
        areNumbers(algorithms, 0xff) &&
        (algorithms.length === 0 || (Boolean(parent?.length) && Boolean(own?.length)))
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

/** What the registry calls an algorithm. Mirrors algorithm_name in dnssec.rs. */
function algorithmText(number: number, t: Translate) {
  const key = `dnssec.algorithm${number}`;
  return Object.hasOwn(en, key) ? t(key) : fill(t("dnssec.algorithmOther"), { number });
}

export function dnssecRows({ domain, end }: Dnssec, t: Translate): FactRow[] {
  const asked = factRow("dnssec.domain", domain, t);
  switch (end.kind) {
    case "asked":
      return [
        asked,
        factRow("dnssec.parent", keysText(end.parent, t), t),
        factRow("dnssec.own", keysText(end.own, t), t),
        ...listRow(
          "dnssec.algorithms",
          end.algorithms.map((number) => algorithmText(number, t)),
          t,
        ),
      ];
    case "shared":
      return [asked, factRow("dnssec.suffix", end.suffix, t)];
    case "notPublic":
      return [];
  }
}
