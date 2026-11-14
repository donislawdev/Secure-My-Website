import { Fragment } from "react";
import { SettingFacts } from "./SettingFacts";
import { cspDetails, type CspInventory } from "./cspSettings.ts";

export function CspPolicyTable({
  inventory,
  t,
}: {
  inventory: CspInventory;
  t: (key: string) => string;
}) {
  const details = cspDetails(inventory, t);
  return (
    <div className="csp-details">
      <p className="muted">{t("csp.tableIntro")}</p>
      {details.modes.map((mode) => (
        <section key={mode.key}>
          {mode.key === "value.reportOnly" && <p className="notice">{t("csp.reportOnlyNotice")}</p>}
          {mode.message !== undefined && (
            <p>
              <strong>{mode.label}</strong> {mode.message}
            </p>
          )}
          {mode.policies.map((policy) => (
            <section key={policy.key} className="csp-policy">
              {policy.directives.length > 0 ? (
                <table className="csp-table">
                  <caption>{policy.label}</caption>
                  <thead>
                    <tr>
                      {["csp.tableDirective", "csp.tableSources", "csp.tableUses"].map((key) => (
                        <th key={key} scope="col">
                          {t(key)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {policy.directives.map((directive) => (
                      <Fragment key={directive.name}>
                        <tr>
                          <th scope="row">
                            <code>{directive.name}</code>
                          </th>
                          <td>
                            <ul className="fact-list">
                              {directive.sources.map((source, index) => (
                                <li key={index}>{source}</li>
                              ))}
                            </ul>
                          </td>
                          <td>
                            <ul className="fact-list">
                              {directive.uses.length > 0 ? (
                                directive.uses.map((use, index) => <li key={index}>{use}</li>)
                              ) : (
                                <li>{t("csp.noListedContext")}</li>
                              )}
                            </ul>
                          </td>
                        </tr>
                        {directive.explanations.length > 0 && (
                          <tr>
                            <td colSpan={3}>
                              <details className="fact-explanations">
                                <summary>
                                  {t("csp.explainDirective").replace("{name}", directive.name)}
                                </summary>
                                <ul>
                                  {directive.explanations.map((note, index) => (
                                    <li key={index}>{note}</li>
                                  ))}
                                </ul>
                              </details>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              ) : (
                <h3>{policy.label}</h3>
              )}
              <SettingFacts rows={policy.facts} />
            </section>
          ))}
        </section>
      ))}
      {details.scope.length > 0 && (
        <details className="fact-explanations">
          <summary>{t("csp.tableScope")}</summary>
          <SettingFacts rows={details.scope} />
        </details>
      )}
    </div>
  );
}
