import example from "../../../../.github/social-preview/example-report.json" with { type: "json" };
import {
  checkIds,
  countFindingsByStatus,
  isReport,
  type FindingStatus,
  type Report,
} from "../model.ts";
import { byPriority, groupLabelKey, statusGroups } from "../audit/status.ts";
import { observedSetting } from "../observedSettings.ts";
import { maxScanAddresses } from "../scan.ts";
import { reportFormats } from "../exportFormats.ts";
import { fill, type Translate } from "../i18n.ts";

/**
 * The picture GitHub shows for the repository. Every word and number on it comes
 * from here, so the card says what the program does today: the number of checks,
 * the address limit, the report formats and the engine's verdict on the example
 * site (.github/social-preview/example-report.json, kept equal to the engine by
 * a test in the header-audit crate).
 */
export interface SocialPreview {
  name: string;
  surfaces: string;
  headline: readonly [string, string];
  lead: string;
  points: readonly { title: string; detail: string }[];
  footer: readonly string[];
  result: {
    address: string;
    /** A counter for each group of the window that has checks. */
    counters: readonly {
      key: string;
      statuses: readonly FindingStatus[];
      count: number;
      label: string;
    }[];
    /** One segment for each check, problems first, as under the counters of the window. */
    bar: readonly FindingStatus[];
    rows: readonly { id: string; status: FindingStatus; title: string; observed: string }[];
    more: string;
  };
  caption: string;
}

/** Checks the card shows by name. The rest are counted in the line under them. */
export const shownRows = 4;

/** Checks the first point names, so the number of the others follows the program. */
const namedChecks = 4;

if (!isReport(example)) throw new Error("example-report.json is not a report of this program");
export const exampleReport: Report = example;

/** "a, b and c", with the conjunction from the resources. */
function list(items: readonly string[], t: Translate): string {
  if (items.length < 2) return items.join("");
  return fill(t("social.list"), { items: items.slice(0, -1).join(", "), last: items.at(-1)! });
}

export function socialPreview(report: Report, t: Translate): SocialPreview {
  const counts = countFindingsByStatus(report.findings);
  const sorted = byPriority(report.findings);
  return {
    name: t("app.name"),
    surfaces: t("social.surfaces"),
    headline: [t("social.headline"), t("social.headlineAccent")],
    lead: t("social.lead"),
    points: [
      {
        title: fill(t("social.checks"), { count: checkIds.length }),
        detail: fill(t("social.checksDetail"), { more: checkIds.length - namedChecks }),
      },
      {
        title: fill(t("social.pages"), { count: maxScanAddresses }),
        detail: t("social.pagesDetail"),
      },
      { title: t("social.ci"), detail: t("social.ciDetail") },
      {
        title: t("social.reports"),
        detail: list(
          reportFormats.map((format) => t(`export.${format}`)),
          t,
        ),
      },
    ],
    footer: [t("social.license"), t("social.privacy"), t("social.platforms")],
    result: {
      address: `${report.origin}/`,
      counters: statusGroups
        .map((group) => ({
          key: group.key,
          statuses: group.statuses,
          count: group.statuses.reduce((sum, status) => sum + counts[status], 0),
          label: t(groupLabelKey(group)),
        }))
        .filter((counter) => counter.count > 0),
      bar: sorted.map((finding) => finding.status),
      rows: sorted.slice(0, shownRows).map((finding) => ({
        id: finding.id,
        status: finding.status,
        title: t(finding.titleKey),
        observed: observedSetting(finding, report.settings, t),
      })),
      more: fill(t("social.more"), { count: report.findings.length - shownRows }),
    },
    caption: t("social.caption"),
  };
}

/** Every text on the card, one to a line, in the order it is drawn. */
export function socialPreviewText(card: SocialPreview): string[] {
  const { result } = card;
  return [
    card.name,
    card.surfaces,
    ...card.headline,
    card.lead,
    ...card.points.flatMap((point) => [point.title, point.detail]),
    card.footer.join(" · "),
    result.address,
    ...result.counters.map((counter) => `${counter.count} ${counter.label}`),
    `bar: ${result.bar.join(" ")}`,
    ...result.rows.flatMap((row) => [`${row.status}: ${row.title}`, row.observed]),
    result.more,
    card.caption,
  ];
}
