import { CheckCatalogue } from "../audit/CheckCatalogue";
import { Facts } from "../ui/Facts";
import { Panel } from "../ui/Panel";
import type { Translate } from "../i18n.ts";
import "./shell.css";

export function AboutScreen({
  version,
  author,
  t,
}: Readonly<{
  version: string;
  author: string;
  t: Translate;
}>) {
  return (
    <>
      <Panel title={t("about.title")} titleLevel={1} description={t("about.lead")}>
        <div className="about">
          <h2>{t("about.doesTitle")}</h2>
          <p>{t("about.does")}</p>
          <h2>{t("about.checksTitle")}</h2>
          <CheckCatalogue t={t} />
          <h2>{t("about.doesNotTitle")}</h2>
          <p>{t("about.doesNot")}</p>
          <h2>{t("about.privacyTitle")}</h2>
          <p>{t("about.privacy")}</p>
        </div>
      </Panel>
      <Panel title={t("about.cliTitle")} description={t("about.cliLead")}>
        <p className="about__command">{t("app.aboutCli")}</p>
      </Panel>
      <Panel title={t("about.versionTitle")}>
        <Facts
          facts={[
            { key: "version", label: t("about.version"), value: version, data: true },
            { key: "author", label: t("about.author"), value: author },
            { key: "license", label: t("about.license"), value: t("about.licenseValue") },
          ]}
        />
      </Panel>
    </>
  );
}
