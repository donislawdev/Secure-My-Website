/*
 * The component catalogue: every control and view of the window in every state
 * it can be drawn in, with the longest texts the resources hold and extreme
 * values. It is a development view reached with --component-catalog (or #catalog
 * in a browser preview). Section names below are developer-facing labels in
 * English, not product text, so they are not translation resources.
 *
 * Hover and keyboard focus are real states of the real controls: they are
 * checked by pointing at and tabbing to them here, never imitated with a class.
 */
import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import en from "../../../../resources/en.json";
import pl from "../../../../resources/pl.json";
import fixture from "./fixture-report.json";
import { AuditScreen } from "../audit/AuditScreen";
import { ChecksPanel } from "../audit/ChecksPanel";
import { ComparisonView } from "../audit/ComparisonView";
import { StatusLabel } from "../audit/StatusGlyph";
import { statusPriority } from "../audit/status.ts";
import { AboutScreen } from "../shell/AboutScreen";
import { AppBar, Page } from "../shell/AppBar";
import { BrandMark } from "../shell/BrandMark";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Facts } from "../ui/Facts";
import { Checkbox, FormGrid, FormRow, SegmentedControl, Select, TextInput } from "../ui/Form";
import { Panel } from "../ui/Panel";
import { Tag } from "../ui/Tag";
import {
  isReport,
  type Finding,
  type Report,
  type ReportComparison,
  type StatusFilter,
} from "../model.ts";
import { translator, type Language, type Translate } from "../i18n.ts";
import type { useAudit } from "../useAudit";
import "./catalog.css";

type Audit = ReturnType<typeof useAudit>;

const noop = () => {};

if (!isReport(fixture)) throw new Error("The catalogue fixture is not a valid report");
const liveReport: Report = fixture;

/** The same synthetic site after fixes: most checks changed, one response context differs. */
const fixedReport: Report = {
  ...liveReport,
  origin: "https://staging.shop.example.test",
  httpVersion: "HTTP/2",
  http3Probe: "confirmed",
  authentication: "bearer",
  httpStatus: 401,
  redirectsFollowed: 1,
  findings: liveReport.findings.map((finding): Finding => {
    switch (finding.id) {
      case "https":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.https",
          guidanceKey: "guidance.https",
        };
      case "hsts":
        return {
          ...finding,
          status: "warning",
          detailKey: "detail.hstsMissing",
          guidanceKey: "guidance.hsts",
        };
      case "cors":
        return {
          ...finding,
          status: "info",
          detailKey: "detail.corsMissing",
          guidanceKey: "guidance.cors",
        };
      case "cookies":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.cookies",
          guidanceKey: "guidance.cookies",
        };
      case "cache":
        return {
          ...finding,
          status: "notApplicable",
          detailKey: "detail.cacheRefused",
          guidanceKey: "guidance.cacheRefused",
        };
      case "legacy":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.legacyXssOff",
          guidanceKey: "guidance.legacyXssOff",
        };
      case "isolation":
        return {
          ...finding,
          status: "pass",
          detailKey: "detail.isolationIsolated",
          guidanceKey: "guidance.isolationOpener",
        };
      default:
        return finding;
    }
  }),
};
/** A saved report that set no cookies, named no software and sent no outdated header, opened read only. */
const {
  cookies: _noCookies,
  disclosure: _noDisclosure,
  legacy: _noLegacy,
  ...settingsWithoutLists
} = liveReport.settings;
const emptyLists: Record<string, Pick<Finding, "status" | "detailKey" | "guidanceKey">> = {
  cookies: {
    status: "notApplicable",
    detailKey: "detail.cookiesNone",
    guidanceKey: "guidance.cookiesNone",
  },
  disclosure: {
    status: "pass",
    detailKey: "detail.disclosureNone",
    guidanceKey: "guidance.disclosureNone",
  },
  legacy: {
    status: "pass",
    detailKey: "detail.legacyNone",
    guidanceKey: "guidance.legacyNone",
  },
};
const savedReport: Report = {
  ...fixedReport,
  redirectStopped: true,
  settings: settingsWithoutLists,
  findings: fixedReport.findings.map((finding) => ({ ...finding, ...emptyLists[finding.id] })),
};

/** Fixture pairs. In the app the engine decides which warnings are new. */
function comparisonOf(older: Report, newer: Report): ReportComparison {
  const changes = older.findings.flatMap((first) => {
    const second = newer.findings.find((f) => f.id === first.id);
    if (!second || second.status === first.status) return [];
    return [{ first, second, newWarning: second.status === "warning" }];
  });
  const warnings = newer.findings.filter((f) => f.status === "warning").length;
  const newWarnings = changes.filter((c) => c.newWarning).length;
  return {
    first: older,
    second: newer,
    contextDiffers: true,
    compared: older.findings.length,
    changes,
    newWarnings,
    repeatedWarnings: warnings - newWarnings,
  };
}

const comparison = comparisonOf(liveReport, fixedReport);
const auditComparison = comparisonOf(fixedReport, liveReport);

function longest(dictionary: Record<string, string>, prefix: string): string {
  return Object.entries(dictionary)
    .filter(([key]) => key.startsWith(prefix))
    .reduce((a, [, value]) => (value.length > a.length ? value : a), "");
}

function sceneAudit(partial: Partial<Audit>): Audit {
  return {
    url: "",
    probeHttp3: false,
    setProbeHttp3: noop,
    setUrl: noop,
    authentication: "none",
    changeAuthentication: noop,
    tokenInput: { current: null },
    busy: false,
    opening: false,
    imported: false,
    openReport: async () => {},
    error: null,
    initialProbeKey: null,
    report: null,
    resultId: 0,
    comparison: null,
    comparisonSides: "saved",
    closeComparison: noop,
    statusFilter: "all",
    setStatusFilter: noop,
    scan: async (event: FormEvent) => event.preventDefault(),
    ...partial,
  };
}

function Section({ name, children }: { name: string; children: ReactNode }) {
  return (
    <section className="catalog__section" aria-label={name}>
      <h2 className="catalog__name">{name}</h2>
      {children}
    </section>
  );
}

function Row({ children }: { children: ReactNode }) {
  return <div className="catalog__row">{children}</div>;
}

/** A full screen inside a frame of the default window width. */
function Scene({
  name,
  children,
  t,
  language,
}: {
  name: string;
  children: ReactNode;
  t: Translate;
  language: Language;
}) {
  return (
    <Section name={name}>
      <div className="catalog__scene">
        <AppBar
          language={language}
          onLanguage={noop}
          locked={false}
          actions={
            <>
              <Button variant="quiet" icon="folderOpen">
                {t("import.title")}
              </Button>
              <Button variant="quiet" icon="info">
                {t("app.about")}
              </Button>
            </>
          }
          t={t}
        />
        <Page label={name}>{children}</Page>
      </div>
    </Section>
  );
}

function InteractiveResult({
  report,
  imported,
  t,
  language,
}: {
  report: Report;
  imported: boolean;
  t: Translate;
  language: Language;
}) {
  const [filter, setFilter] = useState<StatusFilter>("all");
  return (
    <AuditScreen
      audit={sceneAudit({
        url: report.origin,
        report,
        imported,
        statusFilter: filter,
        setStatusFilter: setFilter,
      })}
      language={language}
      exporting={false}
      onExportBusy={noop}
      t={t}
    />
  );
}

export default function Catalog() {
  const [language, setLanguage] = useState<Language>("en");
  const t = useMemo(() => translator(language), [language]);
  const [filter, setFilter] = useState<StatusFilter>("all");
  const [checked, setChecked] = useState(true);
  const [access, setAccess] = useState<"none" | "bearer">("bearer");
  const dictionary: Record<string, string> = language === "en" ? en : pl;
  const longDetail = longest(dictionary, "detail.");
  const longError = longest(dictionary, "error.");
  const longOrigin = `https://${"very-long-subdomain-name.".repeat(8)}example.test:65535`;

  return (
    <div className="catalog">
      <header className="catalog__header">
        <BrandMark />
        <h1>Component catalogue</h1>
        <Select<Language>
          id="catalog-language"
          label={t("app.language")}
          value={language}
          options={[
            { value: "en", label: t("language.en") },
            { value: "pl", label: t("language.pl") },
          ]}
          onChange={setLanguage}
        />
      </header>

      <Section name="Colours">
        <div className="catalog__swatches">
          {[
            "sunken",
            "page",
            "surface",
            "raised",
            "hovered",
            "edge",
            "edge-control",
            "ink",
            "ink-muted",
            "ink-faint",
            "ink-disabled",
            "accent",
            "accent-hovered",
            "accent-pressed",
            "accent-ink",
            "selection",
            "pass",
            "warning",
            "review",
            "info",
            "not-applicable",
            "error",
          ].map((name) => (
            <figure className="catalog__swatch" key={name}>
              <span className={`catalog__chip catalog__chip--${name}`} />
              <figcaption>{name}</figcaption>
            </figure>
          ))}
        </div>
      </Section>

      <Section name="Type scale">
        <h1>{t("inspect.title")}</h1>
        <h2>{t("checks.title")}</h2>
        <h3>{t("check.csp")}</h3>
        <p>{t("inspect.description")}</p>
        <p className="catalog__small">{t("app.requestNote")}</p>
        <code>{longOrigin}</code>
      </Section>

      <Section name="Buttons: primary, secondary, quiet; regular and large; disabled, busy, pressed">
        {(["primary", "secondary", "quiet"] as const).map((variant) => (
          <Row key={variant}>
            <Button variant={variant}>{t("inspect.start")}</Button>
            <Button variant={variant} icon="save">
              {t("export.html")}
            </Button>
            <Button variant={variant} size="large">
              {t("inspect.start")}
            </Button>
            <Button variant={variant} disabled>
              {t("inspect.start")}
            </Button>
            <Button variant={variant} busy>
              {t("inspect.running")}
            </Button>
            <Button variant={variant} pressed>
              {t("checks.all")}
            </Button>
            <Button variant={variant} icon="compare">
              {t("compare.action")}
            </Button>
          </Row>
        ))}
      </Section>

      <Section name="Fields: empty, filled, long, disabled, invalid, password; form grid with the longest labels">
        <FormGrid>
          <FormRow label={t("app.inputLabel")} htmlFor="c-empty" hint={t("app.requestNote")}>
            <TextInput id="c-empty" data large placeholder={t("app.placeholder")} />
          </FormRow>
          <FormRow label={t("app.inputLabel")} htmlFor="c-long">
            <TextInput id="c-long" data value={longOrigin} onChange={noop} />
          </FormRow>
          <FormRow label={t("auth.token")} htmlFor="c-secret" hint={t("auth.inputNote")}>
            <TextInput id="c-secret" type="password" value="synthetic-token" onChange={noop} />
          </FormRow>
          <FormRow label={t("protocol.initialProbe")} htmlFor="c-disabled">
            <TextInput id="c-disabled" data disabled value="https://example.test" onChange={noop} />
          </FormRow>
          <FormRow label={t("auth.mode")} labelId="c-access">
            <SegmentedControl
              name="c-access"
              labelledBy="c-access"
              value={access}
              options={[
                { value: "none", label: t("auth.none") },
                { value: "bearer", label: t("auth.bearer") },
              ]}
              onChange={setAccess}
            />
          </FormRow>
          <FormRow label={t("auth.mode")} labelId="c-access-off">
            <SegmentedControl
              name="c-access-off"
              labelledBy="c-access-off"
              value="none"
              disabled
              options={[
                { value: "none", label: t("auth.none") },
                { value: "bearer", label: t("auth.bearer") },
              ]}
              onChange={noop}
            />
          </FormRow>
          <FormRow label={t("inspect.options")}>
            <Checkbox checked={checked} label={t("protocol.option")} onChange={setChecked} />
            <Checkbox checked={false} label={t("export.includeToken")} onChange={noop} />
            <Checkbox checked disabled label={t("protocol.option")} onChange={noop} />
          </FormRow>
        </FormGrid>
      </Section>

      <Section name="Messages: neutral, caution, error; short and longest">
        <Callout>{t("auth.anonymousContext")}</Callout>
        <Callout title={t("result.tagFile")}>{t("import.notice")}</Callout>
        <Callout tone="caution" title={t("result.redirectTitle")}>
          {t("app.redirectNotice")}
        </Callout>
        <Callout tone="error" role="alert" title={t("app.errorTitle")}>
          {longError}
        </Callout>
      </Section>

      <Section name="Tags and facts">
        <Row>
          <Tag tone="accent">{t("result.tagLive")}</Tag>
          <Tag>{t("result.tagFile")}</Tag>
          <Tag tone="caution">{t("compare.newWarning")}</Tag>
        </Row>
        <Facts
          layout="strip"
          facts={[
            { key: "a", label: t("app.http"), value: "200", data: true },
            { key: "b", label: t("protocol.response"), value: "HTTP/2", data: true },
            { key: "c", label: t("result.http3"), value: t("protocol.requiresHttps") },
            { key: "d", label: t("app.redirects"), value: "5", data: true },
            { key: "e", label: t("result.time"), value: "15000 ms", data: true },
          ]}
        />
        <Facts
          facts={[
            { key: "a", label: t("report.origin"), value: longOrigin, data: true },
            { key: "b", label: t("finding.state"), value: t("state.unknown") },
            { key: "c", label: t("finding.meaning"), value: longDetail },
          ]}
        />
      </Section>

      <Section name="Status glyphs and labels">
        <Row>
          {statusPriority.map((status) => (
            <StatusLabel key={status} status={status} t={t} />
          ))}
        </Row>
      </Section>

      <Section name="Checks: counters as filters, bar, rows closed and open, every evidence table">
        <ChecksPanel
          findings={liveReport.findings}
          settings={liveReport.settings ?? null}
          filter={filter}
          onFilter={setFilter}
          t={t}
        />
      </Section>

      <Panel
        title={t("empty.title")}
        description="Panel with a title, description and actions"
        actions={
          <Button variant="quiet" icon="expand">
            {t("checks.expandAll")}
          </Button>
        }
      >
        <p>{longDetail}</p>
      </Panel>

      <Scene name="Screen: before the first inspection" t={t} language={language}>
        <AuditScreen
          audit={sceneAudit({})}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: waiting for the response" t={t} language={language}>
        <AuditScreen
          audit={sceneAudit({ url: liveReport.origin, busy: true })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: the inspection failed" t={t} language={language}>
        <AuditScreen
          audit={sceneAudit({
            url: liveReport.origin,
            error: "error.tlsUnknownIssuer",
            initialProbeKey: "protocol.confirmed",
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: live result" t={t} language={language}>
        <InteractiveResult report={liveReport} imported={false} t={t} language={language} />
      </Scene>
      <Scene name="Screen: saved report, Bearer 401, redirect stopped" t={t} language={language}>
        <InteractiveResult report={savedReport} imported t={t} language={language} />
      </Scene>
      <Scene name="Screen: comparison of two saved reports" t={t} language={language}>
        <ComparisonView result={comparison} sides="files" onBack={noop} t={t} />
      </Scene>
      <Scene name="Screen: audit compared with a saved report" t={t} language={language}>
        <ComparisonView result={auditComparison} sides="saved" onBack={noop} t={t} />
      </Scene>
      <Scene name="Screen: about" t={t} language={language}>
        <AboutScreen version={__APP_VERSION__} t={t} />
      </Scene>
    </div>
  );
}
