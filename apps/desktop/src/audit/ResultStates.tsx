import { Callout } from "../ui/Callout";
import { Panel } from "../ui/Panel";
import { Spinner } from "../ui/Spinner";
import type { Translate } from "../i18n.ts";
import "./result.css";

const checkIds = ["https", "hsts", "csp", "nosniff", "referrer", "framing", "permissions", "cors"];

/** Before the first result: what an inspection looks at, not an invented sample. */
export function EmptyResult({ t }: { t: Translate }) {
  return (
    <Panel title={t("empty.title")} description={t("empty.description")}>
      <ul className="check-catalogue">
        {checkIds.map((id) => (
          <li key={id}>
            <span className="check-catalogue__name">{t(`check.${id}`)}</span>
            <span className="check-catalogue__purpose">{t(`purpose.${id}`)}</span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

export function WaitingResult({ opening, t }: { opening: boolean; t: Translate }) {
  return (
    <Panel label={t(opening ? "import.opening" : "app.scanning")} busy>
      <p className="waiting" role="status">
        <Spinner />
        <span>{t(opening ? "import.opening" : "waiting.inspecting")}</span>
      </p>
    </Panel>
  );
}

export function FailedResult({
  error,
  probeKey,
  t,
}: {
  error: string;
  probeKey: string | null;
  t: Translate;
}) {
  return (
    <Callout tone="error" role="alert" title={t("app.errorTitle")}>
      <p>{t(error)}</p>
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
