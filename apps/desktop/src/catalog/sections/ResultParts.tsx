import { Row, Section, type CatalogProps } from "../Frame";
import { bugReports, sampleReport } from "../samples/bugReport.ts";
import { liveReport, verdicts } from "../samples/reports.ts";
import { securePage } from "../samples/securePage.ts";
import { longest, longOrigin } from "../samples/texts.ts";
import { noop } from "../samples/window.ts";
import { BugReportView } from "../../audit/BugReport";
import { useOpenRows } from "../../audit/CheckList";
import { ChecksPanel } from "../../audit/ChecksPanel";
import { StatusLabel } from "../../audit/StatusGlyph";
import { statusPriority } from "../../audit/status.ts";
import { Verdict } from "../../audit/Verdict";
import { Disclosure } from "../../ui/Disclosure";
import { Facts } from "../../ui/Facts";
import { Tag } from "../../ui/Tag";

/** What a result is made of. The problems to start with open the checks below them. */
export function ResultParts({ t, language }: Readonly<CatalogProps>) {
  const rows = useOpenRows();
  const secureRows = useOpenRows();
  const longDetail = longest(language, "detail.");
  return (
    <>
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

      <Section name="Bug report: before copying, copied, to copy by hand, not written">
        <BugReportView outcome={null} onCopy={noop} t={t} />
        <BugReportView outcome={{ kind: "copied" }} onCopy={noop} t={t} />
        <BugReportView outcome={{ kind: "byHand", text: sampleReport }} onCopy={noop} t={t} />
        <BugReportView outcome={{ kind: "failed" }} onCopy={noop} t={t} />
      </Section>

      <Section name="Checks: counters, bar, groups, the folded group, rows closed and open, every evidence table">
        <ChecksPanel
          findings={liveReport.findings}
          settings={liveReport.settings ?? null}
          rows={rows}
          bugReports={bugReports}
          t={t}
        />
      </Section>

      <Section name="Checks of a page read over HTTPS: its HTML, the redirect from http://, security.txt, the DNS records and the HSTS preload list">
        <ChecksPanel
          findings={securePage.findings}
          settings={securePage.settings ?? null}
          rows={secureRows}
          bugReports={bugReports}
          t={t}
        />
      </Section>
    </>
  );
}
