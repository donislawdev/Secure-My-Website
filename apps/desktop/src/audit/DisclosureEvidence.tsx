import { disclosureTable, type DisclosureInventory } from "../disclosure.ts";
import type { Translate } from "../i18n.ts";
import { DataTable } from "../ui/DataTable";

// Header names break only after a hyphen. Values can be long without spaces.
const columns = [
  { key: "disclosure.header", words: true },
  { key: "disclosure.value" },
  { key: "disclosure.reveals", words: true },
];

/**
 * One row per listed header: the value as sent, or why the report has none,
 * and what it reveals. Header names and values are copied from the response.
 */
export function DisclosureEvidence({
  inventory,
  t,
}: Readonly<{
  inventory: DisclosureInventory;
  t: Translate;
}>) {
  return (
    <DataTable
      caption={t("check.disclosure")}
      columns={columns.map((column) => ({ label: t(column.key), words: column.words }))}
      rows={disclosureTable(inventory, t).map((row) => ({
        key: row.key,
        label: <code>{row.header}</code>,
        cells: [row.recorded ? <code>{row.value}</code> : row.value, row.reveals],
      }))}
    />
  );
}
