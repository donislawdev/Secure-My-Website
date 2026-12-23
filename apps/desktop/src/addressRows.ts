import { maxScanAddresses } from "./scan.ts";

/** One address field of the form. The key keeps a field's identity when others go. */
export interface AddressRow {
  key: number;
  url: string;
}

/** A filled row with its place on screen, counted from one. */
export interface FilledRow {
  url: string;
  position: number;
}

/** An address as a report shows it, without the query, or null for a text that is not one. */
function shownAddress(text: string) {
  try {
    const { origin, pathname } = new URL(text.trim());
    return `${origin}${pathname}`;
  } catch {
    return null;
  }
}

/**
 * The address fields of the form, without React. Rows are never more than a scan
 * can check, and at least one is always there.
 */
export function addressRows() {
  let next = 0;
  const row = (url: string): AddressRow => ({ key: next++, url });
  return {
    initial: (): AddressRow[] => [row("")],
    /** Rows for a list of addresses, such as an opened project. */
    from: (urls: readonly string[]): AddressRow[] =>
      urls.length > 0 ? urls.slice(0, maxScanAddresses).map(row) : [row("")],
    set: (rows: readonly AddressRow[], index: number, url: string) =>
      rows.map((item, i) => (i === index ? { ...item, url } : item)),
    add: (rows: readonly AddressRow[]) =>
      rows.length < maxScanAddresses ? [...rows, row("")] : [...rows],
    remove: (rows: readonly AddressRow[], index: number) =>
      rows.length > 1 ? rows.filter((_, i) => i !== index) : [row("")],
    /**
     * Puts an address in the field of the one it takes the place of. Without that field,
     * it goes to the first blank one or to a new one. Null when there is no room.
     */
    replace: (rows: readonly AddressRow[], old: string, url: string) => {
      const same = rows.findIndex((item) => shownAddress(item.url) === old);
      const index = same >= 0 ? same : rows.findIndex((item) => item.url.trim() === "");
      if (index >= 0) return rows.map((item, i) => (i === index ? { ...item, url } : item));
      return rows.length < maxScanAddresses ? [...rows, row(url)] : null;
    },
    /** The rows to send, in order. Blank rows are left out. */
    filled: (rows: readonly AddressRow[]): FilledRow[] =>
      rows.flatMap((item, index) =>
        item.url.trim() ? [{ url: item.url.trim(), position: index + 1 }] : [],
      ),
    /**
     * A paste of several lines fills the row it lands in and new rows after it.
     * Blank lines and lines starting with # are skipped, like in an address list
     * file. Null leaves a single line to the field itself. Lines that would go past
     * the limit are dropped, and `truncated` says so.
     */
    paste: (rows: readonly AddressRow[], index: number, text: string) => {
      if (!/[\r\n]/.test(text)) return null;
      const lines = text
        .split(/\r\n|\r|\n/)
        .map((line) => line.trim())
        .filter((line) => line !== "" && !line.startsWith("#"));
      if (lines.length === 0) return null;
      const room = maxScanAddresses - rows.length + 1;
      const kept = lines.slice(0, room);
      const [first, ...rest] = kept;
      const current = rows[index];
      if (!current || first === undefined) return null;
      return {
        rows: [
          ...rows.slice(0, index),
          { ...current, url: first },
          ...rest.map(row),
          ...rows.slice(index + 1),
        ],
        truncated: kept.length < lines.length,
      };
    },
  };
}
