import { factRow, type FactRow } from "./factRow.ts";
import type { Translate } from "./i18n.ts";
import { isErrorKey, isRecord, isSavedAddress, isStatus } from "./savedValues.ts";

/** What http://<host>/ answered: each response, then how the check ended. */
export interface HttpEntry {
  steps: { address: string; status: number }[];
  end:
    { kind: "page" } | { kind: "otherAddress"; location: string } | { kind: "failed"; key: string };
}

const isStep = (value: unknown) =>
  isRecord(value) && isSavedAddress(value.address) && isStatus(value.status);

export function isHttpEntry(value: unknown): value is HttpEntry {
  if (!isRecord(value)) return false;
  const { steps, end } = value;
  if (!Array.isArray(steps) || steps.length > 6 || !steps.every(isStep) || !isRecord(end))
    return false;
  switch (end.kind) {
    case "page":
      return steps.length > 0;
    case "otherAddress":
      return steps.length > 0 && isSavedAddress(end.location);
    case "failed":
      return isErrorKey(end.key);
    default:
      return false;
  }
}

export function httpEntryRows({ steps, end }: HttpEntry, t: Translate): FactRow[] {
  const rows: FactRow[] = [];
  if (steps.length > 0) {
    const path = steps.map((step) => `${step.address} (${step.status})`).join(" → ");
    rows.push(factRow("redirect.steps", path, t));
  }
  if (end.kind === "otherAddress") rows.push(factRow("redirect.notFollowed", end.location, t));
  if (end.kind === "failed") rows.push(factRow("redirect.stopped", t(end.key), t));
  return rows;
}
