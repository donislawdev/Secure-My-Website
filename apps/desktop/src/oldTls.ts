import { factRow, type FactRow } from "./factRow.ts";
import type { Translate } from "./i18n.ts";
import { hasOnly, isRecord } from "./savedValues.ts";

type Answer = "accepted" | "refused" | "unknown";

/** Whether the server still takes the versions of TLS that nobody should use. */
export interface OldTls {
  tls11: Answer;
  tls10: Answer;
}

/**
 * The answers a server can give together. One that refused TLS 1.1 was asked about
 * TLS 1.0 at the same time, and one that said nothing was not asked again.
 */
const possible: Record<string, readonly unknown[]> = {
  accepted: ["accepted", "refused", "unknown"],
  refused: ["accepted", "refused"],
  unknown: ["unknown"],
};

export function isOldTls(value: unknown): value is OldTls {
  if (!isRecord(value) || !hasOnly(value, ["tls11", "tls10"])) return false;
  const { tls11, tls10 } = value;
  return (
    typeof tls11 === "string" &&
    Object.hasOwn(possible, tls11) &&
    Boolean(possible[tls11]?.includes(tls10))
  );
}

export const oldTlsRows = ({ tls11, tls10 }: OldTls, t: Translate): FactRow[] => [
  factRow("oldTls.tls11", t(`oldTls.${tls11}`), t),
  factRow("oldTls.tls10", t(`oldTls.${tls10}`), t),
];
