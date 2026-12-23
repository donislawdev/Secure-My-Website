import { fill, type Translate } from "./i18n.ts";
import type { ScanStep } from "./scan.ts";

/**
 * What the running scan waits for, in one line. A step the window does not know
 * yet says nothing rather than something wrong.
 */
export function stepText(step: ScanStep, t: Translate): string | null {
  switch (step.kind) {
    case "page":
      return t("step.page");
    case "http3":
      return t("step.http3");
    case "host":
      return t("step.host");
    case "domain":
      return t("step.domain");
    case "ipv6":
      return t("step.ipv6");
    case "preloadList":
      return t("step.preloadList");
    case "cors":
      return t("step.cors");
    case "exposedFiles":
      return fill(t("step.exposedFiles"), {
        place: step.place,
        sent: step.sent,
        total: step.total,
      });
    case "listings":
      return fill(t("step.listings"), { sent: step.sent, total: step.total });
    case "sourceMaps":
      return fill(t("step.sourceMaps"), { sent: step.sent, total: step.total });
    default:
      return null;
  }
}

/** Whole seconds as m:ss, or h:mm:ss from an hour, the way a stopwatch shows them. */
export function formatElapsed(seconds: number): string {
  const whole = Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds) : 0;
  const hours = Math.floor(whole / 3600);
  const minutes = Math.floor((whole % 3600) / 60);
  const rest = String(whole % 60).padStart(2, "0");
  return hours > 0 ? `${hours}:${String(minutes).padStart(2, "0")}:${rest}` : `${minutes}:${rest}`;
}
