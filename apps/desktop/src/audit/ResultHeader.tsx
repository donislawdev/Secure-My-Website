import type { ReactNode } from "react";
import { Callout } from "../ui/Callout";
import { Facts, type Fact } from "../ui/Facts";
import { Panel } from "../ui/Panel";
import { authenticationContextKey, probeResultKey, type Report } from "../model.ts";
import { fill, type Translate } from "../i18n.ts";
import "./result.css";

/**
 * Which address and response the checks describe, and anything that limits what
 * they mean. In a scan of several addresses, `heading` says which one this is. In a
 * scan of one address, the header also carries what can be done with the result.
 */
export function ResultHeader({
  address,
  heading,
  finalOrigin,
  report,
  imported,
  actions,
  status,
  t,
}: {
  address: string;
  heading?: string | undefined;
  /** The origin that answered, when it is not the address's own. */
  finalOrigin?: string | undefined;
  report: Report;
  imported: boolean;
  actions?: ReactNode | undefined;
  /** What saving the report said last. */
  status?: ReactNode | undefined;
  t: Translate;
}) {
  const origin: Fact[] = finalOrigin
    ? [{ key: "origin", label: t("result.finalOrigin"), value: finalOrigin, data: true }]
    : [];
  const facts: Fact[] = [
    ...origin,
    { key: "status", label: t("app.http"), value: String(report.httpStatus), data: true },
    {
      key: "protocol",
      label: t("protocol.response"),
      value: report.httpVersion ?? t("protocol.unknown"),
      data: report.httpVersion !== undefined,
    },
    { key: "http3", label: t("result.http3"), value: t(probeResultKey(report.http3Probe)) },
    {
      key: "redirects",
      label: t("app.redirects"),
      value: String(report.redirectsFollowed),
      data: true,
    },
    { key: "headers", label: t("app.headers"), value: String(report.headerCount), data: true },
    {
      key: "time",
      label: t("result.time"),
      value: fill(t("result.milliseconds"), { value: report.elapsedMs }),
      data: true,
    },
    { key: "access", label: t("auth.mode"), value: t(`auth.${report.authentication}`) },
  ];
  const authNotice = authenticationContextKey(report);
  const authCaution = report.httpStatus === 401 || report.httpStatus === 403;
  return (
    <Panel
      label={t("app.results")}
      title={<span className="result__origin">{address}</span>}
      description={heading}
      actions={actions}
    >
      <Facts facts={facts} layout="strip" />
      {status}
      {imported && <Callout>{t("import.notice")}</Callout>}
      {report.authentication === "bearer" && (
        <Callout tone={authCaution ? "caution" : "neutral"}>{t(authNotice)}</Callout>
      )}
      {report.redirectStopped && (
        <Callout tone="caution" title={t("result.redirectTitle")}>
          {t(report.authentication === "bearer" ? "auth.redirectNotice" : "app.redirectNotice")}
        </Callout>
      )}
      {!report.redirectStopped && (report.httpStatus < 200 || report.httpStatus >= 300) && (
        <Callout tone="caution" title={t("result.statusTitle")}>
          {t("app.statusNotice")}
        </Callout>
      )}
    </Panel>
  );
}
