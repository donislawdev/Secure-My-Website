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
import { useMemo, useState, type SubmitEvent, type ReactNode } from "react";
import en from "../../../../resources/en.json";
import pl from "../../../../resources/pl.json";
import fixture from "./fixture-report.json";
import { AuditScreen } from "../audit/AuditScreen";
import { AcceptedList } from "../audit/AcceptedList";
import { OwnPathsField } from "../audit/OwnPathsField";
import { AcceptedSection, type Acceptance } from "../audit/AcceptedSection";
import { AcceptForm } from "../audit/AcceptForm";
import { PageFinder } from "../audit/PageFinder";
import { ChecksPanel } from "../audit/ChecksPanel";
import { useOpenRows } from "../audit/CheckList";
import { Verdict } from "../audit/Verdict";
import { summary } from "../audit/summary.ts";
import { ComparisonView } from "../audit/ComparisonView";
import { ResultActions, type ReportExport } from "../audit/ResultActions";
import { ScanDifferences } from "../audit/ScanDifferences";
import { StatusLabel } from "../audit/StatusGlyph";
import { statusPriority } from "../audit/status.ts";
import { AboutScreen } from "../shell/AboutScreen";
import { AppBar, Page } from "../shell/AppBar";
import { BrandMark } from "../shell/BrandMark";
import { LinkFailureLine, ProjectLinks } from "../shell/ProjectLinks";
import { ActionBar } from "../ui/ActionBar";
import { Button } from "../ui/Button";
import { Callout } from "../ui/Callout";
import { Disclosure } from "../ui/Disclosure";
import { Facts } from "../ui/Facts";
import { Checkbox, FormGrid, FormRow, SegmentedControl, Select, TextInput } from "../ui/Form";
import { Hint } from "../ui/Hint";
import { Panel } from "../ui/Panel";
import { Popover } from "../ui/Popover";
import { StatusLine } from "../ui/StatusLine";
import { Tag } from "../ui/Tag";
import { isReport, statuses, type Finding, type Report, type ReportComparison } from "../model.ts";
import { maxScanAddresses, type ScanComparison, type ScanRun } from "../scan.ts";
import { translator, type Language, type Translate } from "../i18n.ts";
import type { OwnPathsState, useAudit } from "../useAudit";
import type { useProjectFile } from "../useProjectFile";
import { useAcceptedWarnings, type AcceptedWarningsState } from "../useAcceptedWarnings";
import { maxReasonChars, todayUtc, type AcceptedWarning } from "../accepted.ts";
import { projectStatusText, type ProjectStatus } from "../project.ts";
import {
  suggestedSelection,
  toggled,
  type FoundPage,
  type PageChoice,
  type PageNote,
  type Selection,
} from "../pages.ts";
import type { PageSearch } from "../usePageSearch";
import "./catalog.css";

type Audit = ReturnType<typeof useAudit>;
type ProjectFile = ReturnType<typeof useProjectFile>;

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

const noWarnings: Pick<Report, "findings"> = {
  findings: liveReport.findings.map((finding) =>
    finding.status === "warning"
      ? { ...finding, status: "pass", detailKey: "detail.https", guidanceKey: "guidance.https" }
      : finding,
  ),
};

/**
 * One summary per sentence, from the shared fixtures and the smallest reports that
 * reach the rest, then the first with one warning and with every warning accepted.
 */
const nosniffWarning: Finding = {
  id: "nosniff",
  status: "warning",
  titleKey: "check.nosniff",
  detailKey: "detail.nosniffMissing",
  guidanceKey: "guidance.nosniff",
};
const verdicts = [
  summary(liveReport),
  summary({ redirectStopped: false, httpStatus: 200, findings: [nosniffWarning] }),
  summary({ ...liveReport, ...noWarnings }),
  summary({ redirectStopped: false, httpStatus: 200, findings: [] }),
  summary(savedReport),
  summary({ redirectStopped: false, httpStatus: 304, findings: [] }),
  summary(liveReport, (f) => f.id === "cookies"),
  summary(liveReport, (f) => f.status === "warning"),
];

/** Fixture pairs. In the app the engine decides which warnings are new. */
function comparisonOf(older: Report, newer: Report): ReportComparison {
  const changes = older.findings.flatMap((first) => {
    const second = newer.findings.find((f) => f.id === first.id);
    if (!second || second.status === first.status) return [];
    return [{ first, second, newWarning: second.status === "warning" }];
  });
  const warnings = newer.findings.filter((f) => f.status === "warning").length;
  const newWarnings = changes.filter((c) => c.newWarning).length;
  const context = (report: Report) =>
    [report.origin, report.httpStatus, report.httpVersion, report.authentication].join(" ");
  return {
    first: older,
    second: newer,
    contextDiffers: context(older) !== context(newer),
    compared: older.findings.length,
    changes,
    newWarnings,
    repeatedWarnings: warnings - newWarnings,
  };
}

const address = (report: Report, path = "/") => `${report.origin}${path}`;

function singleComparison(older: Report, newer: Report): ScanComparison {
  const reports = comparisonOf(older, newer);
  return {
    entries: [
      {
        first: { address: address(older) },
        second: { address: address(newer) },
        reports,
        unmatchedWarnings: [],
        newWarnings: reports.newWarnings,
      },
    ],
    newWarnings: reports.newWarnings,
    repeatedWarnings: reports.repeatedWarnings,
  };
}

const comparison = singleComparison(liveReport, fixedReport);
const auditComparison = singleComparison(fixedReport, liveReport);

function scanOf(report: Report): ScanRun {
  return {
    schemaVersion: 3,
    authentication: report.authentication,
    entries: [{ address: address(report), report }],
  };
}

/** Several pages of one site: two checked, one that timed out and one with a long path. */
const longPath = `/${"very-long-path-segment/".repeat(10)}end`;
// The waiting screens count from here, so their clocks show minutes, not zero.
const catalogStart = performance.now();
const secondsAgo = (seconds: number) => catalogStart - seconds * 1000;
const severalScan: ScanRun = {
  schemaVersion: 3,
  authentication: liveReport.authentication,
  entries: [
    { address: address(liveReport), report: liveReport },
    { address: address(liveReport, "/account"), report: { ...liveReport, ...noWarnings } },
    {
      // The HTTP/3 check after a failure runs only for an HTTPS address.
      address: "https://status.shop.example.test/",
      failure: { key: "error.timeout", initialOriginProbe: "unconfirmed" },
    },
    { address: address(liveReport, longPath), report: liveReport },
  ],
};

/** Two pages with the same results, so no check differs. */
const sameScan: ScanRun = {
  ...severalScan,
  entries: [
    { address: address(liveReport), report: liveReport },
    { address: address(liveReport, "/about"), report: liveReport },
  ],
};

/** As many pages as a scan holds, every check in every group: the longest lists. */
const spreadScan: ScanRun = {
  ...severalScan,
  entries: Array.from({ length: 20 }, (_, index) => ({
    address: address(liveReport, `/page-${index + 1}`),
    report: {
      ...liveReport,
      findings: liveReport.findings.map((finding, check) => ({
        ...finding,
        status: statuses[(index + check) % statuses.length]!,
      })),
    },
  })),
};

/** One page checked and one not, so there is nothing to compare. */
const oneCheckedScan: ScanRun = { ...severalScan, entries: severalScan.entries.slice(1, 3) };

/** The same pages compared with a baseline that listed other pages. */
const scanComparison: ScanComparison = (() => {
  const changed = comparisonOf(liveReport, { ...liveReport, ...noWarnings });
  const warnings = liveReport.findings.filter((finding) => finding.status === "warning");
  return {
    entries: [
      {
        first: { address: address(liveReport) },
        second: { address: address(liveReport) },
        reports: changed,
        unmatchedWarnings: [],
        newWarnings: changed.newWarnings,
      },
      { first: { address: address(liveReport, "/old") }, unmatchedWarnings: [], newWarnings: 0 },
      {
        first: { address: address(liveReport, "/status") },
        second: { address: address(liveReport, "/status"), failure: "error.timeout" },
        unmatchedWarnings: [],
        newWarnings: 0,
      },
      {
        second: { address: address(liveReport, "/account") },
        unmatchedWarnings: warnings,
        newWarnings: warnings.length,
      },
    ],
    newWarnings: changed.newWarnings + warnings.length,
    repeatedWarnings: changed.repeatedWarnings,
  };
})();

function longest(dictionary: Record<string, string>, prefix: string): string {
  return Object.entries(dictionary)
    .filter(([key]) => key.startsWith(prefix))
    .reduce((a, [, value]) => (value.length > a.length ? value : a), "");
}

function sceneAudit(partial: Partial<Audit>): Audit {
  return {
    targets: [{ key: 0, url: "" }],
    setTarget: noop,
    addTarget: noop,
    removeTarget: noop,
    pasteTargets: () => false,
    pasteTruncated: false,
    canSubmit: true,
    probeHttp3: false,
    setProbeHttp3: noop,
    exposedFiles: false,
    setExposedFiles: noop,
    ownPaths: { kind: "none" },
    openOwnPaths: async () => {},
    removeOwnPaths: noop,
    authentication: "none",
    changeAuthentication: noop,
    tokenInput: { current: null },
    busy: false,
    opening: false,
    progress: null,
    startedAt: null,
    stopping: false,
    stop: noop,
    imported: false,
    openReport: async () => {},
    error: null,
    errorPosition: null,
    initialProbeKey: null,
    scan: null,
    selected: 0,
    select: noop,
    resultId: 0,
    comparison: null,
    comparisonSides: "saved",
    closeComparison: noop,
    submit: async (event: SubmitEvent) => event.preventDefault(),
    projectRequest: () => ({ rows: [], bearer: false, probeHttp3: false }),
    loadProject: noop,
    loadAddresses: noop,
    markInvalid: noop,
    ...partial,
  };
}

function sceneAccepted(
  list: readonly AcceptedWarning[] = [],
  invalid: number | null = null,
): AcceptedWarningsState {
  return { list: [...list], add: noop, remove: noop, load: noop, invalid, markInvalid: noop };
}

/** The catalogue's own today, so ended and current acceptances stay as drawn. */
const today = todayUtc();
const page = address(liveReport);
const longReason =
  `${"Staging serves the old login page until the migration ends. ".repeat(8)}`.slice(
    0,
    maxReasonChars,
  );

/** One accepted warning in each state the form list draws. */
const acceptedStates: AcceptedWarning[] = [
  {
    check: "https",
    detail: "detail.cleartext",
    address: page,
    reason: "Staging runs on plain HTTP behind the VPN. Production uses HTTPS.",
    lastDay: "9999-12-31",
  },
  {
    check: "cookies",
    detail: "detail.cookiesRejected",
    reason: "The theme cookie is being replaced in the next release.",
    lastDay: "2000-01-31",
  },
  { check: "hsts", detail: "detail.hstsMissing", reason: "Old acceptance from before the fix." },
  {
    check: "csp",
    detail: "detail.cspInline",
    address: address(liveReport, longPath),
    reason: longReason,
  },
];

function sceneAcceptance(list: readonly AcceptedWarning[], disabled = false): Acceptance {
  return { page, several: true, today, list, disabled, onAdd: noop, onRemove: noop };
}

function warningOf(id: string): Finding {
  const finding = liveReport.findings.find((item) => item.id === id);
  if (finding?.status !== "warning") throw new Error(`The catalogue fixture has no ${id} warning`);
  return finding;
}

function sceneProject(status: ProjectStatus = { kind: "hint" }, busy = false): ProjectFile {
  return { busy, status, open: async () => {}, save: async () => {} };
}

function scenePages(partial: Partial<PageSearch> = {}): PageSearch {
  return {
    open: false,
    revealId: 0,
    show: noop,
    close: noop,
    site: "",
    setSite: noop,
    canSearch: false,
    status: { kind: "idle" },
    busy: false,
    stopping: false,
    submitSearch: (event: SubmitEvent) => event.preventDefault(),
    openFile: noop,
    stop: noop,
    filter: "",
    setFilter: noop,
    selection: new Set(),
    toggle: noop,
    selectSuggested: noop,
    clearSelection: noop,
    use: noop,
    ...partial,
  };
}

const shop = "https://shop.example.test";

/** Pages of a synthetic shop: a home page, a long blog, nested products and edge cases. */
const shopPages: FoundPage[] = (() => {
  const paths = [
    "",
    ...Array.from({ length: 150 }, (_, n) => `blog/post-${n + 1}`),
    ...Array.from({ length: 30 }, (_, n) => `shop/category-${n % 5}/product-${n + 1}`),
    "about",
    `docs/${"very-long-path-segment-without-a-break-".repeat(12)}end`,
  ];
  return paths.map((path) => ({
    address: `${shop}/${path}`,
    section: `${shop}/${path.split("/")[0]}`,
    level: path === "" ? 0 : path.split("/").length,
  }));
})();

const count = (key: string, value: number): PageNote => ({
  key,
  values: { count: String(value) },
});

/** A search of a site that hit every limit, with every note a search can give. */
const siteChoice: PageChoice = {
  pages: shopPages,
  suggested: [0, 1, 151, 181, 182, 152],
  source: { key: "pages.sourceSite", values: { origin: shop } },
  notes: [
    count("pages.noteSitemapsRead", 50),
    count("pages.noteRepeated", 1204),
    count("pages.noteInvalid", 3),
    count("pages.noteOtherSite", 48),
    count("pages.noteOverLimit", 2311),
    count("pages.noteSitemapsFailed", 2),
    count("pages.noteSitemapsSkipped", 38),
    { key: "pages.noteNotSitemap", values: {} },
    { key: "pages.noteOutOfTime", values: {} },
  ],
  mayMissPages: true,
};

/** A CSV file read without trouble, with the longest column name shown. */
const fileChoice: PageChoice = {
  pages: shopPages.slice(0, 40),
  suggested: [0, 1],
  source: { key: "pages.sourceCsvFile", values: {} },
  notes: [
    count("pages.noteNotText", 7),
    {
      key: "pages.noteColumnNamed",
      values: { name: "Canonical page address ".repeat(3).slice(0, 64), number: "12" },
    },
  ],
  mayMissPages: false,
  fileName: `${"staging-shop-sitemap-export-".repeat(3)}pages.csv`,
};

/** Every page in a section of its own, more than the list draws. */
const flatChoice: PageChoice = {
  pages: Array.from({ length: 600 }, (_, n) => ({
    address: `${shop}/post-${n + 1}`,
    section: `${shop}/post-${n + 1}`,
    level: 1,
  })),
  suggested: Array.from({ length: 20 }, (_, n) => n),
  source: { key: "pages.sourceSitemap", values: { address: `${shop}/sitemap-posts.xml` } },
  notes: [],
  mayMissPages: false,
};

/** A file whose addresses are all on other sites. */
const emptyChoice: PageChoice = {
  pages: [],
  suggested: [],
  source: { key: "pages.sourceTextFile", values: {} },
  notes: [count("pages.noteOtherSite", 12)],
  mayMissPages: false,
  fileName: "pages.txt",
};

/** Found pages with a working filter and selection. */
function InteractivePages({
  choice,
  initialFilter = "",
  initialSelection,
  disabled = false,
  t,
}: {
  choice: PageChoice;
  initialFilter?: string;
  initialSelection?: Selection;
  disabled?: boolean;
  t: Translate;
}) {
  const [filter, setFilter] = useState(initialFilter);
  const [selection, setSelection] = useState<Selection>(
    initialSelection ?? suggestedSelection(choice),
  );
  return (
    <PageFinder
      pages={scenePages({
        open: true,
        site: shop,
        canSearch: true,
        status: { kind: "found", choice },
        filter,
        setFilter,
        selection,
        toggle: (index, on) => setSelection((current) => toggled(current, index, on)),
        selectSuggested: () => setSelection(suggestedSelection(choice)),
        clearSelection: () => setSelection(new Set()),
      })}
      disabled={disabled}
      t={t}
    />
  );
}

const longFileName = `${"staging-shop-checkout-and-account-pages-".repeat(3)}project.json`;

const ownPathKeys = [
  "error.ownPathsRead",
  "error.ownPathsSize",
  "error.ownPathsText",
  "error.ownPathsEmpty",
  "error.ownPathsCount",
  "error.ownPathsInvalid",
  "error.ownPathsLong",
  "error.ownPathsListed",
  "error.ownPathsHarmful",
  "error.ownPathsRepeated",
] as const;

/** Every state of the paths for exposed files, with the longest name and every error. */
const ownPathsStates: [string, OwnPathsState, boolean][] = [
  ["none", { kind: "none" }, false],
  ["opening", { kind: "opening" }, false],
  [
    "a list",
    {
      kind: "loaded",
      choice: {
        fileName: longFileName.replace(".json", ".txt"),
        paths: Array.from({ length: 100 }, (_, index) => `/backup-${index}.zip`),
      },
    },
    false,
  ],
  ...ownPathKeys.map((key): [string, OwnPathsState, boolean] => [
    key,
    { kind: "error", error: { key, line: 1204, first: 17 } },
    false,
  ]),
  [
    "disabled",
    { kind: "loaded", choice: { fileName: "paths.txt", paths: ["/backup-2024.zip"] } },
    true,
  ],
];

/** Every line the form can show about project files, with the longest values. */
const projectStatuses: [string, ProjectStatus][] = [
  ["hint", { kind: "hint" }],
  ["opening", { kind: "opening" }],
  ["saving", { kind: "saving" }],
  ["opened", { kind: "opened", fileName: "shop.json", bearer: false }],
  ["opened with token", { kind: "opened", fileName: longFileName, bearer: true }],
  ["saved", { kind: "saved", fileName: "shop.json", bearer: false }],
  ["saved with token", { kind: "saved", fileName: longFileName, bearer: true }],
  ["cancelled", { kind: "cancelled" }],
  ["wrong value", { kind: "error", error: { key: "error.projectValue", setting: "probeHttp3" } }],
  [
    "unknown long name",
    {
      kind: "error",
      error: { key: "error.projectUnknown", setting: `${"x".repeat(64)}...` },
    },
  ],
  ["syntax", { kind: "error", error: { key: "error.projectSyntax", line: 1204 } }],
  ["report instead", { kind: "error", error: { key: "error.projectIsReport" } }],
  [
    "address in the file",
    {
      kind: "error",
      error: { key: "error.bearerOneOrigin", index: 19 },
      address: { position: 20, source: "file" },
    },
  ],
  [
    "row of the form",
    {
      kind: "error",
      error: { key: "error.addressRepeated", index: 3 },
      address: { position: 5, source: "form" },
    },
  ],
  [
    "accepted warning in the file",
    {
      kind: "error",
      error: { key: "error.acceptedOverlap", accepted: 99, first: 0 },
      accepted: { position: 100, source: "file" },
    },
  ],
  [
    "accepted warning in the form",
    {
      kind: "error",
      error: { key: "error.acceptedAddress", accepted: 3 },
      accepted: { position: 4, source: "form" },
    },
  ],
  [
    "wrong last day",
    {
      kind: "error",
      error: { key: "error.projectValue", setting: "lastDay", accepted: 1 },
      accepted: { position: 2, source: "file" },
    },
  ],
];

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
                {t("project.open")}
              </Button>
              <Button variant="quiet" icon="save">
                {t("project.save")}
              </Button>
              <Button variant="quiet" icon="file">
                {t("import.title")}
              </Button>
              <ProjectLinks onOpen={noop} t={t} />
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

const idleExport: ReportExport = {
  busy: false,
  message: null,
  error: false,
  save: async () => {},
};

/** Rows of the address form, all filled. */
function rowsOf(scan: ScanRun) {
  return scan.entries.map((entry, key) => ({ key, url: entry.address }));
}

function InteractiveResult({
  scan,
  imported,
  initialAccepted = [],
  t,
  language,
}: {
  scan: ScanRun;
  imported: boolean;
  initialAccepted?: readonly AcceptedWarning[];
  t: Translate;
  language: Language;
}) {
  const [selected, setSelected] = useState(0);
  const accepted = useAcceptedWarnings(initialAccepted);
  return (
    <AuditScreen
      pages={scenePages()}
      project={sceneProject()}
      accepted={accepted}
      audit={sceneAudit({
        targets: rowsOf(scan),
        scan,
        selected,
        select: setSelected,
        imported,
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
  const rows = useOpenRows();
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

      <Section name="Buttons: primary, secondary, quiet; regular and large; disabled, busy, pressed, icon only">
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
              {t("checks.expandAll")}
            </Button>
            <Button variant={variant} icon="compare">
              {t("compare.action")}
            </Button>
            <Button variant={variant} icon="close" labelHidden>
              {t("scan.remove")}
            </Button>
            <Button variant={variant} size="large" icon="plus" labelHidden disabled>
              {t("scan.add")}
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

      <Section name="Status lines: every project file state, report saving">
        {projectStatuses.map(([label, status]) => (
          <StatusLine key={label} error={status.kind === "error"}>
            {projectStatusText(status, t)}
          </StatusLine>
        ))}
        <StatusLine>{t("export.newFile")}</StatusLine>
        <StatusLine error>{t("error.exportExists")}</StatusLine>
      </Section>

      <Section name="Your paths for exposed files: none, opening, a list from the longest file name, every error, disabled">
        <FormGrid>
          {ownPathsStates.map(([name, state, disabled]) => (
            <FormRow key={name} label={t("exposedFiles.own")}>
              <OwnPathsField
                state={state}
                disabled={disabled}
                onOpen={noop}
                onRemove={noop}
                t={t}
              />
            </FormRow>
          ))}
        </FormGrid>
      </Section>

      <Section name="Accepted warnings: the list in the form, every state">
        <FormGrid>
          <FormRow
            label={t("accepted.title")}
            hint={t("accepted.hint")}
            hintId="catalog-accepted-empty"
          >
            <AcceptedList
              list={[]}
              today={today}
              unused={[]}
              invalid={null}
              disabled={false}
              onRemove={noop}
              t={t}
            />
          </FormRow>
          <FormRow
            label={t("accepted.title")}
            hint={t("accepted.hint")}
            hintId="catalog-accepted-all"
          >
            <AcceptedList
              list={acceptedStates}
              today={today}
              unused={[2]}
              invalid={3}
              disabled={false}
              onRemove={noop}
              t={t}
            />
          </FormRow>
          <FormRow
            label={t("accepted.title")}
            hint={t("accepted.hint")}
            hintId="catalog-accepted-off"
          >
            <AcceptedList
              list={acceptedStates.slice(0, 2)}
              today={today}
              unused={[]}
              invalid={null}
              disabled
              onRemove={noop}
              t={t}
            />
          </FormRow>
        </FormGrid>
      </Section>

      <Section name="Accepted warnings: under a warning, every state">
        <Panel title={t("check.https")} description="Not accepted, then accepted, then disabled">
          <AcceptedSection finding={warningOf("https")} acceptance={sceneAcceptance([])} t={t} />
          <AcceptedSection
            finding={warningOf("https")}
            acceptance={sceneAcceptance(acceptedStates)}
            t={t}
          />
          <AcceptedSection
            finding={warningOf("https")}
            acceptance={sceneAcceptance([], true)}
            t={t}
          />
        </Panel>
        <Panel title={t("check.cookies")} description="Acceptance ended, and the accept form">
          <AcceptedSection
            finding={warningOf("cookies")}
            acceptance={sceneAcceptance(acceptedStates)}
            t={t}
          />
          <AcceptForm
            finding={warningOf("cookies")}
            acceptance={sceneAcceptance(acceptedStates)}
            initial={{ reason: "", scope: "every", lastDay: "", lastDayComplete: true }}
            onDone={noop}
            t={t}
          />
        </Panel>
        <Panel title={t("check.https")} description="The accept form with every problem shown">
          <AcceptForm
            finding={warningOf("https")}
            acceptance={sceneAcceptance(acceptedStates)}
            initial={{ reason: "", scope: "page", lastDay: "2000-01-01", lastDayComplete: true }}
            initialErrors={{
              reason: "accepted.reasonMissing",
              lastDay: "accepted.lastDayPast",
              limit: "accepted.limit",
            }}
            onDone={noop}
            t={t}
          />
        </Panel>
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

      <Section name="Summary: every sentence, with the problems to start with and without, and with accepted warnings">
        {verdicts.map((verdict, index) => (
          <Verdict key={index} verdict={verdict} onOpen={rows.reveal} t={t} />
        ))}
      </Section>

      <Section name="Folded parts: a line in a section and a group heading, closed and open, the longest text">
        <Disclosure summary={t("finding.technical")}>
          <p>{longDetail}</p>
        </Disclosure>
        <Disclosure summary={longDetail} open onToggle={noop}>
          <p>{longDetail}</p>
        </Disclosure>
        <Disclosure look="heading" summary={t("checks.folded")}>
          <p>{longDetail}</p>
        </Disclosure>
      </Section>

      <Section name="Checks: counters, bar, groups, the folded group, rows closed and open, every evidence table">
        <ChecksPanel
          findings={liveReport.findings}
          settings={liveReport.settings ?? null}
          rows={rows}
          t={t}
        />
      </Section>

      <Panel
        title={t("empty.title")}
        help={<Hint label={t("hint.more")}>{t("empty.description")}</Hint>}
        description="Panel with a title, its hint, a description and actions"
        actions={<Button icon="expand">{t("checks.expandAll")}</Button>}
      >
        <p>{longDetail}</p>
      </Panel>

      <Section name="Hints: beside a label, a title and a note; the longest text; open after a click">
        <FormGrid>
          <FormRow
            label={t("accepted.title")}
            help={<Hint label={t("hint.more")}>{t("accepted.hint")}</Hint>}
          >
            <p>{t("accepted.empty")}</p>
          </FormRow>
          <FormRow
            label={t("inspect.options")}
            help={<Hint label={t("hint.more")}>{longDetail}</Hint>}
          >
            <Checkbox checked={false} label={t("protocol.option")} onChange={noop} />
          </FormRow>
        </FormGrid>
      </Section>

      <Section name="Action bars: a note and the main action last; no note; a long note; an error">
        <ActionBar note={t("app.requestNote")}>
          <Button variant="primary" size="large">
            {t("inspect.start")}
          </Button>
        </ActionBar>
        <ActionBar>
          <Button>{t("accepted.cancel")}</Button>
          <Button variant="primary" icon="check">
            {t("accepted.add")}
          </Button>
        </ActionBar>
        <ActionBar
          note={
            <>
              <span>{longDetail}</span>
              <Hint label={t("hint.more")}>{t("pages.useHint")}</Hint>
            </>
          }
        >
          <Button variant="primary" disabled>
            {t("pages.use")}
          </Button>
        </ActionBar>
        <ActionBar note={<StatusLine error>{t("accepted.limit")}</StatusLine>}>
          <Button variant="primary" busy>
            {t("inspect.running")}
          </Button>
        </ActionBar>
      </Section>

      <Section name="Project links: GitHub and Donate; the line when the browser did not open; in a browser preview">
        <Row>
          <ProjectLinks onOpen={noop} t={t} />
        </Row>
        <LinkFailureLine
          failure={{ address: "https://github.com/donislawdev/Secure-My-Website" }}
          t={t}
        />
        <LinkFailureLine failure={{ key: "error.desktopOnly" }} t={t} />
      </Section>

      <Section name="Result actions: live with a token and several addresses, from a file, disabled; a popover">
        <Row>
          <ResultActions
            imported={false}
            compareLabel={t("compare.savedAction")}
            bearer
            addresses={4}
            exporter={idleExport}
            disabled={false}
            onCompare={noop}
            t={t}
          />
        </Row>
        <Row>
          <ResultActions
            imported
            compareLabel={t("compare.action")}
            bearer={false}
            addresses={1}
            exporter={idleExport}
            disabled={false}
            onCompare={noop}
            t={t}
          />
        </Row>
        <Row>
          <ResultActions
            imported={false}
            compareLabel={t("compare.savedAction")}
            bearer={false}
            addresses={1}
            exporter={idleExport}
            disabled
            onCompare={noop}
            t={t}
          />
        </Row>
        <Row>
          <Popover label={t("pages.find")} icon="search">
            {(close) => (
              <>
                <p>{longDetail}</p>
                <Button onClick={close}>{t("pages.close")}</Button>
              </>
            )}
          </Popover>
        </Row>
      </Section>

      <Section name="Differences between addresses: some, none, every address in every group; nothing with one checked address">
        <ScanDifferences scan={severalScan} t={t} />
        <ScanDifferences scan={sameScan} t={t} />
        <ScanDifferences scan={spreadScan} t={t} />
        <ScanDifferences scan={oneCheckedScan} t={t} />
      </Section>

      <Section name="Find pages: every state of the section">
        <PageFinder pages={scenePages({ open: true })} disabled={false} t={t} />
        <PageFinder
          pages={scenePages({ open: true, site: longOrigin, canSearch: true })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={scenePages({
            open: true,
            site: longOrigin,
            canSearch: true,
            busy: true,
            status: { kind: "searching", address: longOrigin },
          })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={scenePages({
            open: true,
            site: shop,
            canSearch: true,
            busy: true,
            stopping: true,
            status: { kind: "searching", address: shop },
          })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={scenePages({ open: true, busy: true, status: { kind: "choosing" } })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={scenePages({
            open: true,
            site: shop,
            canSearch: true,
            status: { kind: "error", error: { key: "pages.fileIndex", count: 12 } },
          })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={scenePages({
            open: true,
            site: shop,
            canSearch: true,
            status: { kind: "error", error: { key: "pages.sitemapOtherHost" } },
          })}
          disabled
          t={t}
        />
      </Section>

      <Section name="Find pages: found in a site with every note, the section limit and the longest address">
        <InteractivePages choice={siteChoice} t={t} />
      </Section>

      <Section name="Find pages: a CSV file with a scan full of pages, then a filter without a match">
        <InteractivePages
          choice={fileChoice}
          initialSelection={new Set(Array.from({ length: maxScanAddresses }, (_, n) => n))}
          t={t}
        />
        <InteractivePages choice={fileChoice} initialFilter="no-such-page" t={t} />
      </Section>

      <Section name="Find pages: more sections than the list draws, an empty result, and disabled">
        <InteractivePages choice={flatChoice} t={t} />
        <InteractivePages choice={emptyChoice} t={t} />
        <InteractivePages choice={fileChoice} disabled t={t} />
      </Section>

      <Scene name="Screen: before the first inspection" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({})}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: looking for exposed files turned on" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: rowsOf(scanOf(liveReport)),
            probeHttp3: true,
            exposedFiles: true,
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: a scan before its first answer" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: rowsOf(scanOf(liveReport)),
            busy: true,
            startedAt: catalogStart,
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: waiting for the response" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: rowsOf(scanOf(liveReport)),
            busy: true,
            progress: { position: 1, total: 1, address: page, step: { kind: "page" } },
            startedAt: secondsAgo(7),
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: one address asked as other sites" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: rowsOf(scanOf(liveReport)),
            busy: true,
            progress: { position: 1, total: 1, address: page, step: { kind: "cors" } },
            startedAt: secondsAgo(38),
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: the inspection failed" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: rowsOf(scanOf(liveReport)),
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
        <InteractiveResult scan={scanOf(liveReport)} imported={false} t={t} language={language} />
      </Scene>
      <Scene
        name="Screen: live result with one warning accepted and one acceptance ended"
        t={t}
        language={language}
      >
        <InteractiveResult
          scan={scanOf(liveReport)}
          imported={false}
          initialAccepted={acceptedStates}
          t={t}
          language={language}
        />
      </Scene>
      <Scene name="Screen: saved report, Bearer 401, redirect stopped" t={t} language={language}>
        <InteractiveResult scan={scanOf(savedReport)} imported t={t} language={language} />
      </Scene>
      <Scene
        name="Screen: several addresses, one with an error in the list"
        t={t}
        language={language}
      >
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: [...rowsOf(severalScan), { key: 9, url: "ftp://shop.example.test" }],
            error: "error.invalidUrl",
            errorPosition: 5,
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: the address limit reached by a pasted list" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: Array.from({ length: maxScanAddresses }, (_, key) => ({
              key,
              url: address(liveReport, `/page-${key + 1}`),
            })),
            pasteTruncated: true,
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: checking the third of four addresses" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: rowsOf(severalScan),
            busy: true,
            exposedFiles: true,
            progress: {
              position: 3,
              total: 4,
              address: address(liveReport, longPath),
              step: {
                kind: "exposedFiles",
                place: address(liveReport, "/very-long-path-segment/"),
                sent: 34,
                total: 72,
              },
            },
            startedAt: secondsAgo(205),
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: stopping after the current address" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          project={sceneProject()}
          audit={sceneAudit({
            targets: rowsOf(severalScan),
            busy: true,
            exposedFiles: true,
            stopping: true,
            progress: {
              position: 2,
              total: 4,
              address: address(liveReport, "/account"),
              step: { kind: "listings", sent: 2, total: 5 },
            },
            startedAt: secondsAgo(3725),
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: a project with a token opened into the form" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          audit={sceneAudit({ targets: rowsOf(severalScan), authentication: "bearer" })}
          project={sceneProject({ kind: "opened", fileName: "shop-api.json", bearer: true })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: saving a project stopped at an invalid row" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          audit={sceneAudit({
            targets: [...rowsOf(severalScan), { key: 9, url: "ftp://shop.example.test" }],
            errorPosition: 5,
          })}
          project={sceneProject({
            kind: "error",
            error: { key: "error.invalidUrl", index: 4 },
            address: { position: 5, source: "form" },
          })}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: choosing a project file" t={t} language={language}>
        <AuditScreen
          pages={scenePages()}
          accepted={sceneAccepted()}
          audit={sceneAudit({ targets: rowsOf(severalScan) })}
          project={sceneProject({ kind: "opening" }, true)}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: choosing pages found in a sitemap" t={t} language={language}>
        <AuditScreen
          pages={scenePages({
            open: true,
            site: shop,
            canSearch: true,
            status: { kind: "found", choice: siteChoice },
            selection: suggestedSelection(siteChoice),
          })}
          accepted={sceneAccepted()}
          audit={sceneAudit({ targets: [{ key: 0, url: shop }] })}
          project={sceneProject()}
          language={language}
          exporting={false}
          onExportBusy={noop}
          t={t}
        />
      </Scene>
      <Scene name="Screen: result of several addresses, one not checked" t={t} language={language}>
        <InteractiveResult scan={severalScan} imported={false} t={t} language={language} />
      </Scene>
      <Scene name="Screen: comparison of two saved reports" t={t} language={language}>
        <ComparisonView result={comparison} sides="files" onBack={noop} t={t} />
      </Scene>
      <Scene name="Screen: audit compared with a saved report" t={t} language={language}>
        <ComparisonView result={auditComparison} sides="saved" onBack={noop} t={t} />
      </Scene>
      <Scene
        name="Screen: scan of several addresses compared with a baseline"
        t={t}
        language={language}
      >
        <ComparisonView result={scanComparison} sides="saved" onBack={noop} t={t} />
      </Scene>
      <Scene name="Screen: about" t={t} language={language}>
        <AboutScreen version={__APP_VERSION__} author={__APP_AUTHOR__} t={t} />
      </Scene>
    </div>
  );
}
