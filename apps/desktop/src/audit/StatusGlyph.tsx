import type { FindingStatus } from "../model.ts";
import type { Translate } from "../i18n.ts";
import { statusMarks } from "./status.ts";
import "./status.css";

/**
 * Each status has its own shape, so it is told apart without colour: a filled
 * triangle, a filled diamond, an outlined circle with "i", a filled circle with a
 * tick and an outlined circle with a dash (resources/status-marks.json).
 */
export function StatusGlyph({ status }: Readonly<{ status: FindingStatus }>) {
  const shape = statusMarks.get(status)!;
  return (
    <svg
      className={`status-glyph status--${status}${shape.filled ? " status-glyph--filled" : ""}`}
      viewBox="0 0 16 16"
      aria-hidden="true"
      focusable="false"
    >
      <path className="status-glyph__body" d={shape.body} />
      <path className="status-glyph__mark" d={shape.mark} />
    </svg>
  );
}

/** The glyph and the status word together, in the status colour. */
export function StatusLabel({ status, t }: Readonly<{ status: FindingStatus; t: Translate }>) {
  return (
    <span className={`status-label status--${status}`}>
      <StatusGlyph status={status} />
      <span>{t(`status.${status}`)}</span>
    </span>
  );
}
