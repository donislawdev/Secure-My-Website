import { fill, type Translate } from "../i18n.ts";
import { checkIds } from "../checks.ts";
import { type Finding } from "../model.ts";
import type { ScanRun } from "../scan.ts";
import { groupLabelKey, statusGroups, type StatusGroup } from "./status.ts";

/**
 * Checks whose result is not the same on every address of a scan. A view of the
 * scan, never saved. A difference means the result falls into more than one of the
 * groups the counters show, so information and not applicable count as one.
 * Mirrors render/differences.rs, and both run the cases in
 * crates/header-audit/tests/fixtures/scan-differences.json.
 */
export interface ScanDifference {
  id: string;
  titleKey: string;
  /** The groups that hold the check, in the order of the statuses. */
  groups: PlacedGroup[];
}

/** One group of a differing check and the addresses whose result is in it. */
export interface PlacedGroup {
  group: StatusGroup;
  /** Positions in the scan's list of addresses, counted from 1. */
  positions: number[];
}

/** "To fix: 2, 5", the words of a group and the addresses in it. */
export function placedText(placed: PlacedGroup, t: Translate): string {
  return fill(t("scan.differenceGroup"), {
    group: t(groupLabelKey(placed.group)),
    positions: placed.positions.join(", "),
  });
}

/**
 * Checks that differ from page to page on purpose: only some pages set cookies,
 * private pages are cached differently, and an API answers other sites.
 */
const pageSpecific: ReadonlySet<string> = new Set(["cors", "cookies", "cache"]);

/**
 * The differing checks, the worst group first and then in the order of the audit.
 * Undefined when fewer than two addresses have a report, so nothing can be compared.
 */
export function scanDifferences(scan: ScanRun): ScanDifference[] | undefined {
  const reports = scan.entries.flatMap((entry, index) =>
    entry.report ? [{ position: index + 1, findings: entry.report.findings }] : [],
  );
  if (reports.length < 2) return undefined;
  const found: ScanDifference[] = [];
  for (const id of checkIds.filter((id) => !pageSpecific.has(id))) {
    const placed = statusGroups.map((group) => ({
      group,
      positions: [] as number[],
      findings: [] as Finding[],
    }));
    for (const { position, findings } of reports) {
      // A report without this check is not compared on it.
      const finding = findings.find((f) => f.id === id);
      if (!finding) continue;
      const slot = placed.find((p) => p.group.statuses.includes(finding.status));
      if (!slot) throw new Error("every status has a group");
      slot.positions.push(position);
      slot.findings.push(finding);
    }
    const present = placed.filter((p) => p.positions.length > 0);
    if (present.length > 1) {
      found.push({
        id,
        titleKey: present[0]!.findings[0]!.titleKey,
        groups: present.map(({ group, positions }) => ({ group, positions })),
      });
    }
  }
  // The sort is stable, so checks with the same worst group keep the audit order.
  const rank = (difference: ScanDifference) => statusGroups.indexOf(difference.groups[0]!.group);
  return found.sort((a, b) => rank(a) - rank(b));
}
