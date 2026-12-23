import type { ReactNode } from "react";
import "./table.css";

export interface DataColumn {
  label: string;
  /**
   * Words that must not break inside, such as states, or header names that
   * may break only after a hyphen. Other cells can break anywhere.
   */
  words?: boolean | undefined;
}

export interface DataRow {
  key: string;
  /** The heading of the row, in the first column. */
  label: ReactNode;
  /** One cell for each column after the first. */
  cells: readonly ReactNode[];
}

/**
 * A captioned table whose first column names each row. It sits in a frame
 * that scrolls sideways when the table is wider than its card.
 */
export function DataTable({
  caption,
  columns,
  rows,
}: Readonly<{
  caption: string;
  columns: readonly DataColumn[];
  rows: readonly DataRow[];
}>) {
  return (
    <div className="table-frame">
      <table className="table">
        <caption>{caption}</caption>
        <thead>
          <tr>
            {columns.map((column, index) => (
              <th key={index} scope="col">
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.key}>
              <th scope="row" className={columns[0]?.words ? "table__words" : undefined}>
                {row.label}
              </th>
              {row.cells.map((cell, index) => (
                <td key={index} className={columns[index + 1]?.words ? "table__words" : undefined}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
