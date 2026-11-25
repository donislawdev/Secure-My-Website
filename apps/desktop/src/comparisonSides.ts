/**
 * What a comparison puts side by side, and the words for each case. Two opened files
 * keep the order they were chosen in. After an audit, the saved report goes first, like
 * a baseline in the CLI, so a new warning is one this audit has and the saved report did
 * not have with the same explanation.
 */
export const comparisonText = {
  files: {
    action: "compare.action",
    title: "compare.title",
    notice: "import.notice",
    back: "compare.back",
    first: "compare.first",
    second: "compare.second",
  },
  saved: {
    action: "compare.savedAction",
    title: "compare.savedTitle",
    notice: "compare.savedNotice",
    back: "compare.backAudit",
    first: "compare.saved",
    second: "compare.thisAudit",
  },
} as const;

export type ComparisonSides = keyof typeof comparisonText;

/** An opened report is compared as the first file, an audit result as the newer side. */
export function comparisonSides(imported: boolean): ComparisonSides {
  return imported ? "files" : "saved";
}
