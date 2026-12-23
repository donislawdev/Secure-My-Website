import { useState } from "react";
import { Row, Section, type CatalogProps } from "../Frame";
import { projectStatuses } from "../samples/files.ts";
import { longest, longOrigin } from "../samples/texts.ts";
import { longPath } from "../samples/reports.ts";
import { noop } from "../samples/window.ts";
import { RedirectNotice } from "../../audit/ResultHeader";
import { fill } from "../../i18n.ts";
import { Button } from "../../ui/Button";
import { Callout } from "../../ui/Callout";
import { Checkbox, FormGrid, FormRow, SegmentedControl, TextInput } from "../../ui/Form";
import { StatusLine } from "../../ui/StatusLine";
import { projectStatusText } from "../../project.ts";

/** Colours and type, the values every other part is made of. */
export function Foundations({ t }: Readonly<CatalogProps>) {
  return (
    <>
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
    </>
  );
}

/** Every button in every state. */
export function Buttons({ t }: Readonly<CatalogProps>) {
  return (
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
  );
}

/** Every field of a form in every state. */
export function Fields({ t }: Readonly<CatalogProps>) {
  const [checked, setChecked] = useState(true);
  const [access, setAccess] = useState<"none" | "bearer">("bearer");
  return (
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
  );
}

const otherSite = "https://www.shop.example.test/";

/** Messages that stay on screen and lines about the last action. */
export function Messages({ t, language }: Readonly<CatalogProps>) {
  return (
    <>
      <Section name="Messages: neutral, caution, error; short and longest">
        <Callout>{t("auth.anonymousContext")}</Callout>
        <Callout title={t("result.tagFile")}>{t("import.notice")}</Callout>
        <Callout tone="caution" title={t("result.statusTitle")}>
          {fill(t("app.statusNotice"), { status: 403 })}
        </Callout>
        <Callout tone="error" role="alert" title={t("app.errorTitle")}>
          {longest(language, "error.")}
        </Callout>
      </Section>

      <Section name="A redirect the audit stopped at: another address, form locked, token, no address, longest">
        <RedirectNotice to={otherSite} bearer={false} onUse={noop} t={t} />
        <RedirectNotice to={otherSite} bearer={false} onUse={undefined} t={t} />
        <RedirectNotice to={otherSite} bearer onUse={noop} t={t} />
        <RedirectNotice to={null} bearer={false} onUse={noop} t={t} />
        <RedirectNotice to={`${otherSite}${longPath}`} bearer={false} onUse={noop} t={t} />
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
    </>
  );
}
