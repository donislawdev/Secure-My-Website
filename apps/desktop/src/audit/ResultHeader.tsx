import type { ReactNode } from "react";
import { ActionRow } from "../ui/ActionRow";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Disclosure } from "../ui/Disclosure";
import { Facts, type Fact } from "../ui/Facts";
import { Panel } from "../ui/Panel";
import { Verdict } from "./Verdict";
import { isAccepted, type Acceptance } from "./AcceptedSection";
import { summary } from "./summary.ts";
import { authenticationContextKey, probeResultKey, type Report } from "../model.ts";
import { fill, type Translate } from "../i18n.ts";
import "./result.css";

/**
 * Which address the checks describe, what they add up to, and anything that limits
 * what they mean. The facts of the response are folded. In a scan of several
 * addresses, `heading` says which one this is. In a scan of one address, the header
 * also carries what can be done with the result.
 */
export function ResultHeader({
  address,
  heading,
  finalOrigin,
  report,
  acceptance,
  imported,
  actions,
  status,
  onOpen,
  onReplaceAddress,
  t,
}: Readonly<{
  address: string;
  heading?: string | undefined;
  /** The origin that answered, when it is not the address's own. */
  finalOrigin?: string | undefined;
  report: Report;
  /** The project's accepted warnings, which the answer does not suggest fixing. */
  acceptance?: Acceptance | undefined;
  imported: boolean;
  actions?: ReactNode | undefined;
  /** What saving the report said last. */
  status?: ReactNode | undefined;
  /** Opens a check in the list below. */
  onOpen: (findingId: string) => void;
  /** Puts an address in the form in place of another one, absent while the form is locked. */
  onReplaceAddress: ((old: string, url: string) => void) | undefined;
  t: Translate;
}>) {
  const origin: Fact[] = finalOrigin
    ? [{ key: "origin", label: t("result.finalOrigin"), value: finalOrigin, data: true }]
    : [];
  const facts: Fact[] = [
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
      <Verdict
        verdict={summary(report, acceptance && ((finding) => isAccepted(finding, acceptance)))}
        onOpen={onOpen}
        t={t}
      />
      {status}
      {imported && <Callout>{t("import.notice")}</Callout>}
      {report.authentication === "bearer" && (
        <Callout tone={authCaution ? "caution" : "neutral"}>{t(authNotice)}</Callout>
      )}
      {report.redirectStopped && (
        <RedirectNotice
          to={report.settings.redirectTo ?? null}
          bearer={report.authentication === "bearer"}
          onUse={onReplaceAddress && ((to) => onReplaceAddress(address, to))}
          t={t}
        />
      )}
      {!report.redirectStopped && (report.httpStatus < 200 || report.httpStatus >= 300) && (
        <Callout tone="caution" title={t("result.statusTitle")}>
          {fill(t("app.statusNotice"), { status: report.httpStatus })}
        </Callout>
      )}
      {origin.length > 0 && <Facts facts={origin} />}
      <Disclosure summary={t("result.responseDetails")}>
        <Facts facts={facts} layout="strip" />
      </Disclosure>
    </Panel>
  );
}

/**
 * Where the redirect leads that the audit stopped at, and a way to check that page. A
 * request with a token gets no button, because the token would go to an address the
 * site chose.
 */
export function RedirectNotice({
  to,
  bearer,
  onUse,
  t,
}: Readonly<{
  /** Null when the answer named no address that can be shown. */
  to: string | null;
  bearer: boolean;
  /** Absent while the form is locked. */
  onUse: ((to: string) => void) | undefined;
  t: Translate;
}>) {
  const known = bearer ? "auth.redirectNotice" : "app.redirectNotice";
  return (
    <Callout tone="caution" title={t("result.redirectTitle")}>
      <p>{to === null ? t("app.redirectUnknown") : fill(t(known), { address: to })}</p>
      {to !== null && !bearer && (
        <ActionRow>
          <Button disabled={!onUse} onClick={() => onUse?.(to)}>
            {t("app.redirectUse")}
          </Button>
        </ActionRow>
      )}
    </Callout>
  );
}
