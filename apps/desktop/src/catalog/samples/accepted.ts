import { address, liveReport, longPath } from "./reports.ts";
import { noop } from "./window.ts";
import type { Acceptance } from "../../audit/AcceptedSection";
import { maxReasonChars, todayUtc, type AcceptedWarning } from "../../accepted.ts";

/** The catalogue's own today, so ended and current acceptances stay as drawn. */
export const today = todayUtc();

export const page = address(liveReport);

const longReason =
  `${"Staging serves the old login page until the migration ends. ".repeat(8)}`.slice(
    0,
    maxReasonChars,
  );

/** One accepted warning in each state the form list draws. */
export const acceptedStates: AcceptedWarning[] = [
  {
    check: "https",
    detail: "detail.cleartext",
    address: page,
    reason: "Staging runs on plain HTTP behind the VPN. Production uses HTTPS.",
    lastDay: "9999-12-31",
  },
  {
    check: "cookies",
    detail: "detail.cookiesRejected",
    reason: "The theme cookie is being replaced in the next release.",
    lastDay: "2000-01-31",
  },
  { check: "hsts", detail: "detail.hstsMissing", reason: "Old acceptance from before the fix." },
  {
    check: "csp",
    detail: "detail.cspInline",
    address: address(liveReport, longPath),
    reason: longReason,
  },
];

export function acceptanceOf(list: readonly AcceptedWarning[], disabled = false): Acceptance {
  return { page, several: true, today, list, disabled, onAdd: noop, onRemove: noop };
}
