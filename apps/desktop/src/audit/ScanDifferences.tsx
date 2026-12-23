import { Facts } from "../ui/Facts";
import { Panel } from "../ui/Panel";
import { StatusGlyph } from "./StatusGlyph";
import { placedText, scanDifferences } from "./differences.ts";
import { scanFailures, type ScanRun } from "../scan.ts";
import { fill, type Translate } from "../i18n.ts";
import "./scan.css";

/**
 * The checks whose result is not the same on every checked address of a scan,
 * with the addresses of each group as their numbers in the list above, or that
 * there are none. Nothing when fewer than two addresses have a report.
 */
export function ScanDifferences({ scan, t }: Readonly<{ scan: ScanRun; t: Translate }>) {
  const differences = scanDifferences(scan);
  if (!differences) return null;
  const checked = scan.entries.length - scanFailures(scan);
  return (
    <Panel
      title={t("scan.differencesTitle")}
      description={differences.length > 0 ? t("scan.differencesLead") : undefined}
    >
      {differences.length > 0 ? (
        <Facts
          facts={differences.map((difference) => ({
            key: difference.id,
            label: t(difference.titleKey),
            value: (
              <span className="scan__groups">
                {difference.groups.map((placed) => (
                  <span
                    className={`scan__count scan__count--positions status--${placed.group.statuses[0]}`}
                    key={placed.group.key}
                  >
                    {placed.group.statuses.map((status) => (
                      <StatusGlyph key={status} status={status} />
                    ))}
                    {placedText(placed, t)}
                  </span>
                ))}
              </span>
            ),
          }))}
        />
      ) : (
        <p className="scan__summary">{fill(t("scan.differencesNone"), { checked })}</p>
      )}
    </Panel>
  );
}
