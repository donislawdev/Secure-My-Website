import { factRow, listRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { isCodeList, type PageResource } from "./pageResource.ts";
import { isCount, isRecord } from "./savedValues.ts";

/** Mirrors IntegrityPolicy in rules/integrity_policy.rs. */
interface IntegrityPolicy {
  destinations: ("script" | "style")[];
  unreadable: boolean;
  blocked?: number;
  blockedExamples: PageResource[];
}

export interface IntegrityPolicies {
  enforced?: IntegrityPolicy;
  reportOnly?: IntegrityPolicy;
}

function isIntegrityPolicy(value: unknown): boolean {
  if (!isRecord(value)) return false;
  const { destinations, unreadable } = value;
  const blocked = value.blocked ?? 0;
  return (
    Array.isArray(destinations) &&
    destinations.length <= 2 &&
    new Set(destinations).size === destinations.length &&
    destinations.every((d: unknown) => d === "script" || d === "style") &&
    typeof unreadable === "boolean" &&
    (!unreadable || destinations.length === 0) &&
    isCount(blocked) &&
    isCodeList(value.blockedExamples, blocked)
  );
}

export function isIntegrityPolicies(value: unknown): value is IntegrityPolicies {
  if (!isRecord(value)) return false;
  const sent = [value.enforced, value.reportOnly].filter((policy) => policy !== undefined);
  return sent.length > 0 && sent.every(isIntegrityPolicy);
}

function coveredKey([first, second]: IntegrityPolicy["destinations"]) {
  if (first === undefined) return "integrityPolicy.nothing";
  if (second !== undefined) return "integrityPolicy.scriptsStyles";
  return first === "script" ? "integrityPolicy.scripts" : "integrityPolicy.styles";
}

function policyText({ destinations, unreadable, blocked }: IntegrityPolicy, t: Translate) {
  if (unreadable) return t("integrityPolicy.unreadable");
  const covers = t(coveredKey(destinations));
  return blocked === undefined ? covers : fill(t("integrityPolicy.value"), { covers, blocked });
}

export function integrityPolicyRows(policies: IntegrityPolicies, t: Translate): FactRow[] {
  const rows = (policy: IntegrityPolicy | undefined, key: string, examplesKey: string) =>
    policy
      ? [
          factRow(key, policyText(policy, t), t),
          ...listRow(
            examplesKey,
            policy.blockedExamples.map((example) => example.address),
            t,
          ),
        ]
      : [];
  return [
    ...rows(policies.enforced, "integrityPolicy.enforced", "integrityPolicy.blockedExamples"),
    ...rows(
      policies.reportOnly,
      "integrityPolicy.reportOnly",
      "integrityPolicy.reportOnlyExamples",
    ),
  ];
}
