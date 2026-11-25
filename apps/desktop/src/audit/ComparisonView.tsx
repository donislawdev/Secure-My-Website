import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Facts } from "../ui/Facts";
import { Icon } from "../ui/Icon";
import { Panel } from "../ui/Panel";
import { Tag } from "../ui/Tag";
import { StatusLabel } from "./StatusGlyph";
import { CheckRow } from "./CheckRow";
import { useOpenRows } from "./CheckList";
import type { ReportComparison, ResponseContext } from "../model.ts";
import { comparisonText, type ComparisonSides } from "../comparisonSides.ts";
import { fill, type Translate } from "../i18n.ts";
import "./comparison.css";

const sides = ["first", "second"] as const;

function contextFacts(value: ResponseContext, t: Translate) {
  return [
    { key: "origin", label: t("report.origin"), value: value.origin, data: true },
    { key: "status", label: t("app.http"), value: String(value.httpStatus), data: true },
    {
      key: "protocol",
      label: t("protocol.response"),
      value: value.httpVersion ?? t("protocol.unrecorded"),
    },
    { key: "access", label: t("auth.mode"), value: t(`auth.${value.authentication}`) },
    { key: "redirects", label: t("app.redirects"), value: String(value.redirectsFollowed) },
    {
      key: "redirect",
      label: t("compare.redirectLabel"),
      value: t(value.redirectStopped ? "compare.stopped" : "compare.finished"),
    },
  ];
}

/**
 * Two reports side by side: their contexts, then only the checks that differ. A check
 * that warns in the second report without the same warning in the first is marked new.
 */
export function ComparisonView({
  result,
  sides: kind,
  onBack,
  t,
}: {
  result: ReportComparison;
  sides: ComparisonSides;
  onBack: () => void;
  t: Translate;
}) {
  const rows = useOpenRows();
  const text = comparisonText[kind];
  return (
    <div className="result-stack">
      <Panel
        title={t(text.title)}
        description={t("compare.scope")}
        actions={
          <Button icon="arrowLeft" onClick={onBack}>
            {t(text.back)}
          </Button>
        }
      >
        <Callout>{t(text.notice)}</Callout>
        <div className="comparison__sides">
          {sides.map((side) => (
            <section className="comparison__side" key={side} aria-label={t(text[side])}>
              <h3>{t(text[side])}</h3>
              <Facts facts={contextFacts(result[side], t)} />
            </section>
          ))}
        </div>
        {result.contextDiffers && <Callout tone="caution">{t("compare.differentContext")}</Callout>}
      </Panel>
      <Panel
        title={t("compare.changesTitle")}
        description={
          result.changes.length === 0
            ? t("compare.noChanges")
            : fill(t("compare.changed"), {
                count: result.changes.length,
                total: result.compared,
              })
        }
        actions={
          <Tag tone={result.newWarnings > 0 ? "caution" : "neutral"}>
            {fill(t("compare.newWarnings"), { count: result.newWarnings })}
          </Tag>
        }
      >
        {result.changes.length > 0 && (
          <ul className="checks">
            {result.changes.map((change) => (
              <CheckRow
                key={change.first.id}
                id={`change-${change.first.id}`}
                status={change.second.status}
                title={t(change.first.titleKey)}
                subtitle={
                  <span className="comparison__transition">
                    <StatusLabel status={change.first.status} t={t} />
                    <Icon name="chevronRight" />
                    <StatusLabel status={change.second.status} t={t} />
                    {change.newWarning && <Tag tone="caution">{t("compare.newWarning")}</Tag>}
                  </span>
                }
                open={rows.open.has(change.first.id)}
                onToggle={() => rows.toggle(change.first.id)}
              >
                <div className="comparison__sides">
                  {sides.map((side) => (
                    <section className="check__section comparison__side" key={side}>
                      <h4 className="check__heading">{t(text[side])}</h4>
                      <StatusLabel status={change[side].status} t={t} />
                      <p>{t(change[side].detailKey)}</p>
                      <h4 className="check__heading">{t("finding.nextStep")}</h4>
                      <p>{t(change[side].guidanceKey)}</p>
                    </section>
                  ))}
                </div>
              </CheckRow>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
