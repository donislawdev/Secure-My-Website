import type { Finding, Report } from "./model.ts";
import { isReport } from "./model.ts";

interface HstsSettings {
  maxAgeSeconds: string | null;
  includeSubdomains: boolean;
}

export interface ObservedSettings {
  hsts: HstsSettings | null;
  nosniff: "observed.absent" | "observed.repeated" | "observed.nosniffInvalid" | null;
  framing: "observed.xfoDeny" | "observed.xfoSameOrigin" | null;
}

export function settingState(finding: Finding, settings: ObservedSettings | null): string {
  switch (finding.detailKey) {
    case "detail.https":
    case "detail.cleartext":
    case "detail.httpsAfterHttp":
      return "state.observed";
    case "detail.cspMissing":
    case "detail.referrerMissing":
    case "detail.permissionsMissing":
    case "detail.corsMissing":
    case "detail.hstsMissing":
      return "state.absent";
    case "detail.nosniffMissing":
      if (settings?.nosniff === "observed.absent") return "state.absent";
      if (
        settings?.nosniff === "observed.nosniffInvalid" ||
        settings?.nosniff === "observed.repeated"
      )
        return "state.invalid";
      return "state.unknown";
    case "detail.hstsInvalid":
    case "detail.corsCredentialsInvalid":
      return "state.invalid";
    case "detail.hstsDisabled":
      return "state.off";
    case "detail.hstsHttp":
    case "detail.hstsIp":
    case "detail.noDocument":
    case "detail.documentOnly":
    case "detail.redirectStopped":
      return "state.skipped";
    case "detail.contentTypeUncertain":
    case "detail.hstsUncertain":
    case "detail.framingMissing":
    case "detail.framingCspUncertain":
    case "detail.framingCspLimited":
    case "detail.notModified":
      return "state.unknown";
    case "detail.hsts":
    case "detail.hstsLimited":
    case "detail.cspPresent":
    case "detail.cspEmpty":
    case "detail.cspNoScriptPolicy":
    case "detail.cspScriptPartial":
    case "detail.cspScriptSources":
    case "detail.cspInline":
    case "detail.cspEval":
    case "detail.cspInlineEval":
    case "detail.cspMultiple":
    case "detail.cspUncertain":
    case "detail.cspLimited":
    case "detail.cspReportOnly":
    case "detail.nosniff":
    case "detail.referrer":
    case "detail.referrerReview":
    case "detail.referrerNoReferrer":
    case "detail.referrerSameOrigin":
    case "detail.referrerStrictOrigin":
    case "detail.referrerStrictOriginCrossOrigin":
    case "detail.referrerOrigin":
    case "detail.referrerOriginCrossOrigin":
    case "detail.referrerUnsafeUrl":
    case "detail.referrerWhenDowngrade":
    case "detail.referrerRepeated":
    case "detail.referrerUnrecognized":
    case "detail.referrerUnsupported":
    case "detail.referrerLimited":
    case "detail.framing":
    case "detail.framingCsp":
    case "detail.permissionsPresent":
    case "detail.corsPresent":
    case "detail.corsWildcardCredentials":
    case "detail.corsWildcard":
    case "detail.corsNull":
    case "detail.corsNullCredentials":
    case "detail.corsExplicit":
    case "detail.corsExplicitCredentials":
    case "detail.corsUncertain":
    case "detail.corsOriginUnassessed":
    case "detail.corsCredentialsWithoutOrigin":
    case "detail.framingCspDeny":
    case "detail.framingCspSelf":
    case "detail.framingCspSources":
      return "state.present";
    default:
      return "state.unknown";
  }
}

function isHsts(value: unknown): value is HstsSettings {
  if (typeof value !== "object" || value === null) return false;
  const h = value as Record<string, unknown>;
  const age = h.maxAgeSeconds;
  return (
    typeof h.includeSubdomains === "boolean" &&
    (age === null ||
      (typeof age === "string" &&
        /^(?:0|[1-9][0-9]{0,19})$/.test(age) &&
        (age.length < 20 || age <= "18446744073709551615")))
  );
}

export function isLiveAudit(
  value: unknown,
): value is { report: Report; settings: ObservedSettings } {
  if (typeof value !== "object" || value === null) return false;
  const r = value as Record<string, unknown>;
  if (!isReport(r.report) || typeof r.settings !== "object" || r.settings === null) return false;
  const s = r.settings as Record<string, unknown>;
  return (
    (s.hsts === null || isHsts(s.hsts)) &&
    (s.nosniff === null ||
      s.nosniff === "observed.absent" ||
      s.nosniff === "observed.repeated" ||
      s.nosniff === "observed.nosniffInvalid") &&
    (s.framing === null ||
      s.framing === "observed.xfoDeny" ||
      s.framing === "observed.xfoSameOrigin")
  );
}

export function observedSetting(
  finding: Finding,
  settings: ObservedSettings | null,
  t: (key: string) => string,
): string {
  if (finding.id === "hsts" && settings?.hsts) {
    return t("observed.hstsSettings")
      .replace("{seconds}", settings.hsts.maxAgeSeconds ?? t("observed.ageOverflow"))
      .replace(
        "{subdomains}",
        t(settings.hsts.includeSubdomains ? "observed.included" : "observed.omitted"),
      );
  }
  if (finding.id === "nosniff" && settings?.nosniff) return t(settings.nosniff);
  if (finding.id === "framing" && settings?.framing) return t(settings.framing);
  return t(finding.detailKey.replace(/^detail\./, "observed."));
}
