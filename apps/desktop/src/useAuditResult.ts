import { useState } from "react";
import { comparisonSides } from "./comparisonSides.ts";
import type { ScanComparison, ScanRun } from "./scan.ts";

/** The scan on screen, or two scans compared. */
export function useAuditResult() {
  const [scan, setScan] = useState<ScanRun | null>(null);
  /** The scan came from a file, so it is read only. */
  const [imported, setImported] = useState(false);
  const [selected, setSelected] = useState(0);
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  // Changes with every new result, so views keyed by it start fresh (closed rows).
  const [id, setId] = useState(0);

  return {
    scan,
    imported,
    /** The address of the scan whose result is open. */
    selected,
    select: setSelected,
    id,
    comparison,
    comparisonSides: comparisonSides(imported),
    show: (result: ScanRun, fromFile: boolean) => {
      setScan(result);
      setImported(fromFile);
      setSelected(0);
      setComparison(null);
      setId((last) => last + 1);
    },
    compare: setComparison,
    closeComparison: () => setComparison(null),
    clear: () => {
      setScan(null);
      setImported(false);
      setComparison(null);
    },
  };
}

export type AuditResult = ReturnType<typeof useAuditResult>;
