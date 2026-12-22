import { isDmarc, dmarcRows as rowsOfDmarc, type Dmarc } from "./dmarc.ts";
import { isSavedName, levels } from "./domainName.ts";
import { factRow, type FactRow } from "./factRow.ts";
import type { Translate } from "./i18n.ts";
import { hasOnly, isRecord } from "./savedValues.ts";
import { isSpf, spfRows as rowsOfSpf, type Spf } from "./spf.ts";

/** The mail records of a domain, as its DNS says. */
export interface Mail {
  domain: string;
  end:
    | { kind: "asked"; spf: Spf; dmarc: Dmarc }
    /** A site under a name many sites share, without records of its own. */
    | { kind: "shared"; suffix: string }
    | { kind: "notPublic" };
}

function isEnd(end: unknown, domain: string) {
  if (!isRecord(end)) return false;
  switch (end.kind) {
    case "asked":
      return hasOnly(end, ["kind", "spf", "dmarc"]) && isSpf(end.spf) && isDmarc(end.dmarc, domain);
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

export function isMail(value: unknown): value is Mail {
  if (!isRecord(value)) return false;
  const { domain, end } = value;
  return hasOnly(value, ["domain", "end"]) && isSavedName(domain) && isEnd(end, domain);
}

type Asked = Extract<Mail["end"], { kind: "asked" }>;

/** The domain asked about, then what one check says about it. */
function rows({ domain, end }: Mail, t: Translate, check: (asked: Asked) => FactRow[]): FactRow[] {
  const asked = factRow("mail.domain", domain, t);
  switch (end.kind) {
    case "asked":
      return [asked, ...check(end)];
    case "shared":
      return [asked, factRow("mail.suffix", end.suffix, t)];
    case "notPublic":
      return [];
  }
}

export const spfRows = (mail: Mail, t: Translate) => rows(mail, t, ({ spf }) => rowsOfSpf(spf, t));

export const dmarcRows = (mail: Mail, t: Translate) =>
  rows(mail, t, ({ dmarc }) => rowsOfDmarc(dmarc, mail.domain, t));
