import { Fragment } from "react";
import { Callout } from "../ui/Callout";
import { Disclosure } from "../ui/Disclosure";
import { Facts } from "../ui/Facts";
import { cspDetails, type CspInventory } from "../cspSettings.ts";
import { fill, type Translate } from "../i18n.ts";
import "../ui/table.css";
import "./evidence.css";

/**
 * Every recorded CSP policy as its own table: the directive, the sources it
 * declares and what the directive governs. Explanations open per directive.
 */
export function CspEvidence({ inventory, t }: Readonly<{ inventory: CspInventory; t: Translate }>) {
  const details = cspDetails(inventory, t);
  return (
    <div className="evidence">
      <p className="evidence__intro">{t("csp.tableIntro")}</p>
      {details.modes.map((mode) => (
        <div className="evidence" key={mode.key}>
          {mode.key === "value.reportOnly" && (
            <Callout tone="caution">{t("csp.reportOnlyNotice")}</Callout>
          )}
          {mode.message !== undefined && (
            <p>
              <strong>{mode.label}</strong> {mode.message}
            </p>
          )}
          {mode.policies.map((policy) => (
            <div className="evidence" key={policy.key}>
              {policy.directives.length > 0 ? (
                <div className="table-frame">
                  <table className="table">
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
                              <ul className="table__list">
                                {directive.sources.map((source, index) => (
                                  <li key={index}>{source}</li>
                                ))}
                              </ul>
                            </td>
                            <td>
                              <ul className="table__list">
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
                                <Disclosure
                                  summary={fill(t("csp.explainDirective"), {
                                    name: directive.name,
                                  })}
                                >
                                  <ul className="evidence__notes">
                                    {directive.explanations.map((note, index) => (
                                      <li key={index}>{note}</li>
                                    ))}
                                  </ul>
                                </Disclosure>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <h4>{policy.label}</h4>
              )}
              {policy.facts.length > 0 && <Facts facts={policy.facts} />}
            </div>
          ))}
        </div>
      ))}
      {details.scope.length > 0 && (
        <Disclosure summary={t("csp.tableScope")}>
          <Facts facts={details.scope} />
        </Disclosure>
      )}
    </div>
  );
}
