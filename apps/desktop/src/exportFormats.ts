/** Formats offered for saving a report, the one meant for people first. */
export const reportFormats = ["html", "markdown", "json"] as const;
export type ReportFormat = (typeof reportFormats)[number];
