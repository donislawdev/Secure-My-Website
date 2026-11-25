import { Callout } from "../ui/Callout";
import { Facts, type Fact } from "../ui/Facts";
import { Panel } from "../ui/Panel";
import { Tag } from "../ui/Tag";
import { authenticationContextKey, probeResultKey, type Report } from "../model.ts";
import { fill, type Translate } from "../i18n.ts";
import "./result.css";

/** Which response the checks describe, and anything that limits what they mean. */
export function ResultHeader({
  report,
  imported,
  t,
}: {
  report: Report;
  imported: boolean;
  t: Translate;
}) {
  const facts: Fact[] = [
    { key: "status", label: t("app.http"), value: String(report.httpStatus), data: true },
    {
      key: "protocol",
      label: t("protocol.response"),
      value: report.httpVersion ?? t("protocol.unrecorded"),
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
      title={<span className="result__origin">{report.origin}</span>}
      description={imported ? undefined : t("result.sourceLive")}
      actions={
        <Tag tone={imported ? "neutral" : "accent"}>
          {t(imported ? "result.tagFile" : "result.tagLive")}
        </Tag>
      }
    >
      <Facts facts={facts} layout="strip" />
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
