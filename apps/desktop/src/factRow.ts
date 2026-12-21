import type { Translate } from "./i18n.ts";

/** One line of the details of a check. */
export interface FactRow {
  key: string;
  label: string;
  value: string;
}

/** A row whose key is also the key of its label. */
export const factRow = (key: string, value: string, t: Translate): FactRow => ({
  key,
  label: t(key),
  value,
});

/** A row with a list, or nothing when the list is empty. */
export const listRow = (key: string, items: readonly string[], t: Translate): FactRow[] =>
  items.length > 0 ? [factRow(key, items.join(", "), t)] : [];
