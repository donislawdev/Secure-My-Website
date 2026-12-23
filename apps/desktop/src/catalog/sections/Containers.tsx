import { Row, Section, type CatalogProps } from "../Frame";
import { oneCheckedScan, sameScan, severalScan, spreadScan } from "../samples/reports.ts";
import { longest } from "../samples/texts.ts";
import { noop } from "../samples/window.ts";
import { Help } from "../../audit/Help";
import { ResultActions, type ReportExport } from "../../audit/ResultActions";
import { ScanDifferences } from "../../audit/ScanDifferences";
import { LinkFailureLine, ProjectLinks } from "../../shell/ProjectLinks";
import { ActionBar } from "../../ui/ActionBar";
import { Button } from "../../ui/Button";
import { Checkbox, FormGrid, FormRow } from "../../ui/Form";
import { Panel } from "../../ui/Panel";
import { Popover } from "../../ui/Popover";
import { StatusLine } from "../../ui/StatusLine";

const idleExport: ReportExport = {
  busy: false,
  message: null,
  error: false,
  save: async () => {},
};

/** A panel with everything it can hold, and explanations behind their icons. */
export function PanelsAndHints({ t, language }: Readonly<CatalogProps>) {
  const longDetail = longest(language, "detail.");
  return (
    <>
      <Panel
        title={t("empty.title")}
        help={<Help t={t}>{t("empty.description")}</Help>}
        description="Panel with a title, its hint, a description and actions"
        actions={<Button icon="expand">{t("checks.expandAll")}</Button>}
      >
        <p>{longDetail}</p>
      </Panel>

      <Section name="Hints: beside a label, a title and a note; the longest text; open after a click">
        <FormGrid>
          <FormRow label={t("accepted.title")} help={<Help t={t}>{t("accepted.hint")}</Help>}>
            <p>{t("accepted.empty")}</p>
          </FormRow>
          <FormRow label={t("inspect.options")} help={<Help t={t}>{longDetail}</Help>}>
            <Checkbox checked={false} label={t("protocol.option")} onChange={noop} />
          </FormRow>
        </FormGrid>
      </Section>
    </>
  );
}

/** Rows of actions, in a form, about the project and about a result. */
export function Actions({ t, language }: Readonly<CatalogProps>) {
  const longDetail = longest(language, "detail.");
  return (
    <>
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
              <Help t={t}>{t("pages.useHint")}</Help>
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
    </>
  );
}

/** What differs between the addresses of one scan. */
export function Differences({ t }: Readonly<CatalogProps>) {
  return (
    <Section name="Differences between addresses: some, none, every address in every group; nothing with one checked address">
      <ScanDifferences scan={severalScan} t={t} />
      <ScanDifferences scan={sameScan} t={t} />
      <ScanDifferences scan={spreadScan} t={t} />
      <ScanDifferences scan={oneCheckedScan} t={t} />
    </Section>
  );
}
