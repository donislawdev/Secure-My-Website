import type { ReactNode } from "react";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Hint } from "../ui/Hint";
import { Panel } from "../ui/Panel";
import { Spinner } from "../ui/Spinner";
import { checkIds, probeResultKey } from "../model.ts";
import type { EntryFailure, ScanProgress } from "../scan.ts";
import { fill, type Translate } from "../i18n.ts";
import "./result.css";

/**
 * Before the first result: what an inspection looks at, not an invented sample.
 * The checks are listed by name, and each icon tells what that check looks at.
 */
export function EmptyResult({ t }: { t: Translate }) {
  return (
    <Panel
      title={t("empty.title")}
      help={<Hint label={t("hint.more")}>{t("empty.description")}</Hint>}
    >
      <ul className="check-catalogue">
        {checkIds.map((id) => (
          <li key={id}>
            <span>{t(`check.${id}`)}</span>
            <Hint label={t("hint.more")}>{t(`purpose.${id}`)}</Hint>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

/**
 * While a request or a file is on its way. A scan of several addresses says which
 * one it is checking and can be stopped after it.
 */
export function WaitingResult({
  opening,
  progress,
  stopping,
  onStop,
  t,
}: {
  opening: boolean;
  progress: ScanProgress | null;
  stopping: boolean;
  onStop: () => void;
  t: Translate;
}) {
  const several = !opening && progress !== null && progress.total > 1;
  return (
    <Panel label={t(opening ? "import.opening" : "app.scanning")} busy>
      <div className="waiting">
        <p className="waiting__status" role="status">
          <Spinner />
          <span>
            {opening
              ? t("import.opening")
              : several
                ? fill(t("scan.progress"), { position: progress.position, total: progress.total })
                : t("waiting.inspecting")}
          </span>
        </p>
        {several && <p className="waiting__address">{progress.address}</p>}
        {several && (
          <div className="waiting__actions">
            <Button icon="stop" disabled={stopping} onClick={onStop}>
              {t(stopping ? "scan.stopping" : "scan.stop")}
            </Button>
          </div>
        )}
      </div>
    </Panel>
  );
}

export function FailedResult({
  error,
  position,
  probeKey,
  t,
}: {
  error: string;
  /** The address the error is about, counted from one. */
  position?: number | null | undefined;
  probeKey: string | null;
  t: Translate;
}) {
  return (
    <Callout tone="error" role="alert" title={t("app.errorTitle")}>
      <p>{position ? fill(t("scan.addressError"), { position, message: t(error) }) : t(error)}</p>
      {probeKey && (
        <p>
          <strong>{t("protocol.initialProbe")}</strong>
          {": "}
          {t(probeKey)}
        </p>
      )}
    </Callout>
  );
}

/** An address of a scan that has no report, and why. */
export function EntryFailurePanel({
  address,
  heading,
  failure,
  actions,
  status,
  t,
}: {
  address: string;
  heading?: string | undefined;
  failure: EntryFailure;
  actions?: ReactNode | undefined;
  /** What saving the report said last. */
  status?: ReactNode | undefined;
  t: Translate;
}) {
  return (
    <Panel
      label={t("app.results")}
      title={<span className="result__origin">{address}</span>}
      description={heading}
      actions={actions}
    >
      {status}
      <Callout tone="caution" title={t("scan.notChecked")}>
        <p>{t(failure.key)}</p>
        {failure.initialOriginProbe && (
          <p>
            <strong>{t("protocol.initialProbe")}</strong>
            {": "}
            {t(probeResultKey(failure.initialOriginProbe))}
          </p>
        )}
      </Callout>
    </Panel>
  );
}
