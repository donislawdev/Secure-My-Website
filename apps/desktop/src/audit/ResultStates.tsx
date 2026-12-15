import type { ReactNode } from "react";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Facts, type Fact } from "../ui/Facts";
import { Hint } from "../ui/Hint";
import { Panel } from "../ui/Panel";
import { Spinner } from "../ui/Spinner";
import { CheckCatalogue } from "./CheckCatalogue";
import { probeResultKey } from "../model.ts";
import type { EntryFailure, ScanProgress } from "../scan.ts";
import { fill, type Translate } from "../i18n.ts";
import { formatElapsed, stepText } from "../progress.ts";
import { useElapsed } from "../useElapsed.ts";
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
      <CheckCatalogue t={t} />
    </Panel>
  );
}

/**
 * While a scan or a file is on its way. A scan says which address it checks, what
 * that address waits for and how long the scan has run, so a wait of minutes does
 * not look like a window that stopped. A scan of several addresses can be stopped
 * after the current one.
 */
export function WaitingResult({
  opening,
  progress,
  startedAt,
  stopping,
  onStop,
  t,
}: {
  opening: boolean;
  progress: ScanProgress | null;
  /** When the scan started, a performance.now() time. */
  startedAt: number | null;
  stopping: boolean;
  onStop: () => void;
  t: Translate;
}) {
  const elapsed = useElapsed(opening ? null : startedAt);
  const several = !opening && progress !== null && progress.total > 1;
  const now = progress ? stepText(progress.step, t) : t("waiting.starting");
  const facts: Fact[] = opening
    ? []
    : [
        ...(progress
          ? [{ key: "address", label: t("waiting.address"), value: progress.address, data: true }]
          : []),
        ...(now ? [{ key: "now", label: t("waiting.now"), value: now }] : []),
        ...(elapsed !== null
          ? [{ key: "elapsed", label: t("waiting.elapsed"), value: formatElapsed(elapsed) }]
          : []),
      ];
  return (
    <Panel label={t(opening ? "import.opening" : "app.scanning")} busy>
      <div className="waiting">
        {/* Only this line is read aloud: the step and the clock change too often. */}
        <p className="waiting__status" role="status">
          <Spinner />
          <span>
            {opening
              ? t("import.opening")
              : several
                ? fill(t("scan.progress"), { position: progress.position, total: progress.total })
                : t("waiting.one")}
          </span>
        </p>
        {facts.length > 0 && <Facts facts={facts} />}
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
