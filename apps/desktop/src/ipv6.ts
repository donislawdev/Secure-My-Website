import { isSavedName } from "./domainName.ts";
import { factRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { hasOnly, isAllOrTheMost, isOneOf, isRecord } from "./savedValues.ts";

const connections = ["accepted", "failed", "notTried"] as const;

/** Ends that carry nothing more. */
const bare = ["missing", "noAnswer", "notPublic"] as const;

/** Whether the site can be reached over IPv6. */
export interface Ipv6 {
  host: string;
  end:
    | {
        kind: "found";
        /** The first few of them. */
        addresses: string[];
        count: number;
        connection: (typeof connections)[number];
      }
    | { kind: (typeof bare)[number] };
}

/** Mirrors MAX_ADDRESSES in ipv6.rs. */
const maxAddresses = 5;

/** An address as Rust reads it. A URL holds one in brackets, and refuses anything else there. */
const isIpv6Address = (value: unknown) =>
  typeof value === "string" && /^[0-9a-f:.]+$/i.test(value) && URL.canParse(`http://[${value}]/`);

function isEnd(end: unknown) {
  if (!isRecord(end)) return false;
  if (end.kind !== "found") return hasOnly(end, ["kind"]) && isOneOf(end.kind, bare);
  const { addresses, count, connection } = end;
  return (
    hasOnly(end, ["kind", "addresses", "count", "connection"]) &&
    isAllOrTheMost(addresses, count, maxAddresses) &&
    addresses.length > 0 &&
    addresses.every(isIpv6Address) &&
    isOneOf(connection, connections)
  );
}

export function isIpv6(value: unknown): value is Ipv6 {
  if (!isRecord(value)) return false;
  const { host, end } = value;
  return hasOnly(value, ["host", "end"]) && isSavedName(host) && isEnd(end);
}

export function ipv6Rows({ host, end }: Ipv6, t: Translate): FactRow[] {
  const asked = factRow("ipv6.host", host, t);
  switch (end.kind) {
    case "found": {
      const more = end.count - end.addresses.length;
      const rest = more > 0 ? ` ${fill(t("value.andMore"), { count: more })}` : "";
      return [
        asked,
        factRow("ipv6.addresses", end.addresses.join(", ") + rest, t),
        factRow("ipv6.connection", t(`ipv6.${end.connection}`), t),
      ];
    }
    case "missing":
    case "noAnswer":
      return [asked];
    case "notPublic":
      return [];
  }
}
