import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Facts } from "../ui/Facts";
import { Icon } from "../ui/Icon";
import { Panel } from "../ui/Panel";
import { Tag } from "../ui/Tag";
import { StatusLabel } from "./StatusGlyph";
import { CheckRow } from "./CheckRow";
import { useOpenRows } from "./CheckList";
import { Help } from "./Help";
import type { ReportComparison, ResponseContext } from "../model.ts";
import {
  comparedAddress,
  type EntryComparison,
  type EntrySide,
  type ScanComparison,
} from "../scan.ts";
import { comparisonText, type ComparisonSides } from "../comparisonSides.ts";
import { fill, type Translate } from "../i18n.ts";
import { asksForAction } from "./status.ts";
import "./comparison.css";

const sides = ["first", "second"] as const;
type SideText = (typeof comparisonText)[ComparisonSides];

function contextFacts(value: ResponseContext, t: Translate) {
  return [
    { key: "origin", label: t("report.origin"), value: value.origin, data: true },
    { key: "status", label: t("app.http"), value: String(value.httpStatus), data: true },
    {
      key: "protocol",
      label: t("protocol.response"),
      value: value.httpVersion ?? t("protocol.unknown"),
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

function NewWarnings({ count, t }: Readonly<{ count: number; t: Translate }>) {
  return (
    <Tag tone={count > 0 ? "caution" : "neutral"}>{fill(t("compare.newWarnings"), { count })}</Tag>
  );
}

/** The two responses side by side, and whether their contexts differ. */
function ContextSides({
  result,
  text,
  t,
}: Readonly<{
  result: ReportComparison;
  text: SideText;
  t: Translate;
}>) {
  return (
    <>
      <div className="comparison__sides">
        {sides.map((side) => (
          <section className="comparison__side" key={side} aria-label={t(text[side])}>
            <h3>{t(text[side])}</h3>
            <Facts facts={contextFacts(result[side], t)} />
          </section>
        ))}
      </div>
      {result.contextDiffers && <Callout tone="caution">{t("compare.differentContext")}</Callout>}
    </>
  );
}

/** Only the checks that differ, each opening to both explanations. */
function ChangeList({
  result,
  text,
  anchor,
  t,
}: Readonly<{
  result: ReportComparison;
  text: SideText;
  /** Keeps row ids unique when several addresses are on one screen. */
  anchor: string;
  t: Translate;
}>) {
  const rows = useOpenRows();
  return (
    <ul className="checks">
      {result.changes.map((change) => (
        <CheckRow
          key={change.first.id}
          id={`${anchor}change-${change.first.id}`}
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
                {asksForAction(change[side].status) && (
                  <>
                    <h4 className="check__heading">{t("finding.nextStep")}</h4>
                    <p>{t(change[side].guidanceKey)}</p>
                  </>
                )}
              </section>
            ))}
          </div>
        </CheckRow>
      ))}
    </ul>
  );
}

function sideState(side: EntrySide | undefined, t: Translate): string {
  if (!side) return t("compare.notListed");
  if (side.failure) return `${t("scan.notChecked")}: ${t(side.failure)}`;
  return t("compare.checked");
}

/** One address of two compared scans: its changes, or why there is nothing to compare. */
function EntryPanel({
  entry,
  index,
  text,
  t,
}: Readonly<{
  entry: EntryComparison;
  index: number;
  text: SideText;
  t: Translate;
}>) {
  const rows = useOpenRows();
  const reports = entry.reports;
  return (
    <Panel
      title={<span className="result__origin">{comparedAddress(entry)}</span>}
      actions={<NewWarnings count={entry.newWarnings} t={t} />}
    >
      {reports ? (
        <>
          <ContextSides result={reports} text={text} t={t} />
          {reports.changes.length === 0 ? (
            <p>{t("compare.noChanges")}</p>
          ) : (
            <ChangeList result={reports} text={text} anchor={`address-${index}-`} t={t} />
          )}
        </>
      ) : (
        <>
          <Facts
            facts={sides.map((side) => ({
              key: side,
              label: t(text[side]),
              value: sideState(entry[side], t),
            }))}
          />
          {entry.unmatchedWarnings.length > 0 && (
            <ul className="checks">
              {entry.unmatchedWarnings.map((finding) => (
                <CheckRow
                  key={finding.id}
                  id={`address-${index}-new-${finding.id}`}
                  status={finding.status}
                  title={t(finding.titleKey)}
                  subtitle={<Tag tone="caution">{t("compare.newWarning")}</Tag>}
                  open={rows.open.has(finding.id)}
                  onToggle={() => rows.toggle(finding.id)}
                >
                  <section className="check__section">
                    <p>{t(finding.detailKey)}</p>
                    <h4 className="check__heading">{t("finding.nextStep")}</h4>
                    <p>{t(finding.guidanceKey)}</p>
                  </section>
                </CheckRow>
              ))}
            </ul>
          )}
        </>
      )}
    </Panel>
  );
}

/**
 * Two reports side by side: their contexts, then only the checks that differ. A check
 * that warns in the second report without the same warning in the first is marked new.
 * Scans of several addresses get one section per address.
 */
export function ComparisonView({
  result,
  sides: kind,
  onBack,
  t,
}: Readonly<{
  result: ScanComparison;
  sides: ComparisonSides;
  onBack: () => void;
  t: Translate;
}>) {
  const text = comparisonText[kind];
  const only = result.entries.length === 1 ? result.entries[0] : undefined;
  const reports = only?.reports;
  return (
    <div className="result-stack">
      <Panel
        title={t(text.title)}
        help={<Help t={t}>{t("compare.scope")}</Help>}
        actions={
          <Button icon="arrowLeft" onClick={onBack}>
            {t(text.back)}
          </Button>
        }
      >
        <Callout>{t(text.notice)}</Callout>
        {reports ? (
          <ContextSides result={reports} text={text} t={t} />
        ) : (
          <div className="comparison__summary">
            <p>{fill(t("compare.addresses"), { count: result.entries.length })}</p>
            <NewWarnings count={result.newWarnings} t={t} />
          </div>
        )}
      </Panel>
      {reports ? (
        <Panel
          title={t("compare.changesTitle")}
          description={
            reports.changes.length === 0
              ? t("compare.noChanges")
              : fill(t("compare.changed"), {
                  count: reports.changes.length,
                  total: reports.compared,
                })
          }
          actions={<NewWarnings count={reports.newWarnings} t={t} />}
        >
          {reports.changes.length > 0 && (
            <ChangeList result={reports} text={text} anchor="" t={t} />
          )}
        </Panel>
      ) : (
        result.entries.map((entry, index) => (
          <EntryPanel key={comparedAddress(entry)} entry={entry} index={index} text={text} t={t} />
        ))
      )}
    </div>
  );
}
