import en from "../../../resources/en.json" with { type: "json" };
import { cspSourceNotes } from "./cspSelection.ts";
import type { FactRow } from "./factRow.ts";
import type { Translate } from "./i18n.ts";
import { isRecord } from "./savedValues.ts";
import { isSandboxValues, sandboxNotes } from "./cspSandbox.ts";
import { isUpgradeValues, upgradeNotes } from "./cspUpgrade.ts";
import { isTrustedTypesValues, trustedTypesNotes } from "./cspTrustedTypes.ts";
import { isTrustedPolicyValues, trustedPolicyNotes } from "./cspTrustedPolicies.ts";

interface Policy {
  directives: Record<string, string[]>;
  otherDirectives: boolean;
  /** Recognized hosts by directive. Empty when none were recognized. */
  hostSources: Record<string, HostSource[]>;
  /** Repeats after the first declaration. Empty when nothing was repeated. */
  duplicateDirectives: Record<string, number>;
  trustedTypesPolicyNames?: string[];
}

interface HostSource {
  source: string;
  pathOmitted: boolean;
}

type PolicyList = { policies: Policy[] } | "limit" | "unsupported";

export interface CspInventory {
  enforced?: PolicyList;
  reportOnly?: PolicyList;
}

const sourceKeys = new Set([
  "value.wildcard",
  "value.cspSelf",
  "value.cspNone",
  "value.cspInline",
  "value.cspEval",
  "value.cspWasmEval",
  "value.cspStrictDynamic",
  "value.cspUnsafeHashes",
  "value.cspNonce",
  "value.cspHash",
  "value.cspHosts",
  "value.httpScheme",
  "value.httpsScheme",
  "value.dataScheme",
  "value.otherExpressions",
  "value.emptyList",
]);

/** Mirrors MAX_POLICIES, MAX_DIRECTIVES and MAX_SOURCE_CATEGORIES in rules/csp. */
const maxPolicies = 32;
const maxDirectives = 128;
const maxSourceCategories = 128;
/** Hosts and names of Trusted Types policies: how many, and their length together. */
const maxNames = 64;
const maxNamesLength = 2048;

/** Directives that take their own values instead of a source list. */
const declarations = new Map<
  string,
  (values: unknown[], policy: Record<string, unknown>) => boolean
>([
  ["sandbox", isSandboxValues],
  ["upgrade-insecure-requests", isUpgradeValues],
  ["require-trusted-types-for", isTrustedTypesValues],
  [
    "trusted-types",
    (values, policy) => isTrustedPolicyValues(values, policy.trustedTypesPolicyNames),
  ],
]);

function isSourceList(name: string, values: unknown[], hosts: Record<string, unknown>) {
  return (
    name.includes("-") &&
    Object.hasOwn(en, `fact.csp.${name}`) &&
    values.length > 0 &&
    new Set(values).size === values.length &&
    values.every((value) => (sourceKeys as Set<unknown>).has(value)) &&
    values.includes("value.cspHosts") === Object.hasOwn(hosts, name) &&
    (!values.includes("value.emptyList") || values.length === 1)
  );
}

const isHost = (value: unknown) =>
  isRecord(value) &&
  typeof value.source === "string" &&
  value.source.length <= maxNamesLength &&
  typeof value.pathOmitted === "boolean" &&
  isHostSource(value.source, value.pathOmitted);

function isHostList(value: unknown) {
  if (!Array.isArray(value) || value.length === 0 || !value.every(isHost)) return false;
  const hosts = value as HostSource[];
  return new Set(hosts.map((host) => `${host.source}/${host.pathOmitted}`)).size === hosts.length;
}

const isRepeatCount = (value: unknown) =>
  Number.isInteger(value) && (value as number) >= 1 && (value as number) < maxDirectives;

function isPolicy(value: unknown): value is Policy {
  if (!isRecord(value)) return false;
  const { directives, duplicateDirectives, hostSources, otherDirectives } = value;
  if (!isRecord(directives) || !isRecord(duplicateDirectives) || !isRecord(hostSources))
    return false;
  const isSent = (name: string) => Object.hasOwn(directives, name);
  const names = value.trustedTypesPolicyNames;
  return (
    typeof otherDirectives === "boolean" &&
    (otherDirectives || Object.keys(directives).length > 0) &&
    (names === undefined || isSent("trusted-types")) &&
    Object.keys(duplicateDirectives).every(isSent) &&
    Object.values(duplicateDirectives).every(isRepeatCount) &&
    Object.keys(hostSources).every((name) => isSent(name) && !declarations.has(name)) &&
    Object.values(hostSources).every(isHostList) &&
    Object.entries(directives).every(
      ([name, values]) =>
        Array.isArray(values) &&
        (declarations.get(name)?.(values, value) ?? isSourceList(name, values, hostSources)),
    )
  );
}

/** The limits hold for all policies of a mode together. */
function isWithinLimits(policies: Policy[]) {
  const total = (count: (policy: Policy) => number) =>
    policies.reduce((sum, policy) => sum + count(policy), 0);
  const isShort = (names: string[]) =>
    names.length <= maxNames && names.join("").length <= maxNamesLength;
  return (
    total(
      ({ directives, duplicateDirectives, otherDirectives }) =>
        Object.keys(directives).length +
        Object.values(duplicateDirectives).reduce((sum, count) => sum + count, 0) +
        Number(otherDirectives),
    ) <= maxDirectives &&
    total(({ directives }) => Object.values(directives).flat().length) <= maxSourceCategories &&
    isShort(policies.flatMap((policy) => policy.trustedTypesPolicyNames ?? [])) &&
    isShort(
      policies.flatMap(({ hostSources }) =>
        Object.values(hostSources)
          .flat()
          .map((host) => host.source),
      ),
    )
  );
}

function isPolicyList(list: unknown): list is PolicyList {
  if (list === "limit" || list === "unsupported") return true;
  if (!isRecord(list) || !Array.isArray(list.policies) || list.policies.length > maxPolicies)
    return false;
  return list.policies.every(isPolicy) && isWithinLimits(list.policies);
}

export function isCspInventory(value: unknown): value is CspInventory {
  return (
    isRecord(value) &&
    (value.enforced !== undefined || value.reportOnly !== undefined) &&
    (value.enforced === undefined || isPolicyList(value.enforced)) &&
    (value.reportOnly === undefined || isPolicyList(value.reportOnly))
  );
}

// A saved projection has no path, credentials, query, fragment or nonce payload.
// Preserve explicit ports, trailing dots and a missing scheme exactly as stored.
function isHostSource(source: string, pathOmitted: boolean) {
  if (!source || (source === "*" && !pathOmitted) || source !== source.toLowerCase()) return false;
  return /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:\*|(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.?)(?::(?:[0-9]+|\*))?$/.test(
    source,
  );
}

export interface CspDirectiveDetails {
  name: string;
  sources: string[];
  uses: string[];
  explanations: string[];
  row: FactRow;
}

export interface CspPolicyDetails {
  key: string;
  label: string;
  directives: CspDirectiveDetails[];
  facts: FactRow[];
}

export interface CspDetails {
  modes: { key: string; label: string; message?: string; policies: CspPolicyDetails[] }[];
  scope: FactRow[];
}

const modeKeys = { enforced: "value.enforcement", reportOnly: "value.reportOnly" } as const;

/** One policy of the page, with the texts that name it. */
interface NamedPolicy {
  policy: Policy;
  key: string;
  label: string;
  reportOnly: boolean;
}

const directiveLabel = ({ label }: NamedPolicy, name: string, t: Translate) =>
  t("csp.directive").replace("{policy}", label).replace("{name}", name);

function declarationNotes(name: string, values: string[], names: string[], reportOnly: boolean) {
  switch (name) {
    case "sandbox":
      return sandboxNotes(values, reportOnly);
    case "upgrade-insecure-requests":
      return upgradeNotes(values, reportOnly);
    case "require-trusted-types-for":
      return trustedTypesNotes(values, reportOnly);
    default:
      return trustedPolicyNotes(values, names, reportOnly);
  }
}

/** A directive that takes its own values, such as sandbox. */
function declarationDetails(
  named: NamedPolicy,
  name: string,
  values: string[],
  t: Translate,
): CspDirectiveDetails {
  const names = named.policy.trustedTypesPolicyNames ?? [];
  const notes = declarationNotes(name, values, names, named.reportOnly);
  const sources = values.flatMap((key) =>
    key === "value.cspPolicyNames"
      ? names.map((policyName) => t("csp.policyName").replace("{name}", policyName))
      : [t(key)],
  );
  const uses = notes.uses.map(t);
  const explanations = notes.explanations.map(t);
  return {
    name,
    sources,
    uses,
    explanations,
    row: {
      key: `${named.key}.${name}`,
      label: directiveLabel(named, name, t),
      value: [...sources, ...uses, ...explanations].join("\n"),
    },
  };
}

function hostTexts(hosts: HostSource[] | undefined, t: Translate) {
  if (!hosts) return [t("value.unassessed")];
  return hosts.map(({ source, pathOmitted }) =>
    pathOmitted ? t("csp.hostPathOmitted").replace("{source}", source) : source,
  );
}

/** A directive with a list of sources, such as script-src. */
function sourceDetails(
  named: NamedPolicy,
  name: string,
  values: string[],
  notes: ReturnType<typeof cspSourceNotes>,
  t: Translate,
): CspDirectiveDetails {
  const sources = values.flatMap((key) =>
    key === "value.cspHosts" ? hostTexts(named.policy.hostSources[name], t) : [t(key)],
  );
  const none = noneNote(values, t);
  return {
    name,
    sources,
    uses: notes.uses.get(name) ?? [],
    explanations: [...(none ? [none] : []), ...(notes.explanations.get(name) ?? [])],
    row: {
      key: `${named.key}.${name}`,
      label: directiveLabel(named, name, t),
      value: sources.join(", ") + (none ? "\n" + none : "") + (notes.directives.get(name) ?? ""),
    },
  };
}

function repeatsText(repeats: Record<string, number>, t: Translate) {
  const names = Object.keys(repeats).sort((a, b) => (a < b ? -1 : 1));
  if (names.length === 0) return t("csp.duplicatesNone");
  return names
    .map((name) =>
      t("csp.duplicateCount").replace("{name}", name).replace("{count}", String(repeats[name])),
    )
    .join(", ");
}

function policyDetails(named: NamedPolicy, t: Translate): CspPolicyDetails {
  const { policy, key, label, reportOnly } = named;
  const notes = cspSourceNotes(policy.directives, t);
  const directives = Object.entries(policy.directives).map(([name, values]) =>
    declarations.has(name)
      ? declarationDetails(named, name, values, t)
      : sourceDetails(named, name, values, notes, t),
  );
  const facts: FactRow[] = notes.assessments.map(({ labelKey, value }) => ({
    key: `${key}.${labelKey}`,
    label: t(labelKey).replace("{policy}", label),
    value: value + (reportOnly ? "\n" + t("csp.reportOnlyNotice") : ""),
  }));
  if (policy.otherDirectives) facts.push({ key, label, value: t("csp.otherDirectives") });
  if (notes.absent !== undefined)
    facts.push({
      key: `${key}.source.absent`,
      label: t("csp.sourceAbsent").replace("{policy}", label),
      value: notes.absent,
    });
  facts.push({
    key: `${key}.duplicates`,
    label: t("csp.duplicatesLabel").replace("{policy}", label),
    value: repeatsText(policy.duplicateDirectives, t),
  });
  return { key, label, directives, facts };
}

function modeDetails(mode: keyof typeof modeKeys, list: PolicyList, t: Translate) {
  const key = modeKeys[mode];
  const label = t(key);
  if (typeof list === "string") return { key, label, message: t(`csp.${list}`), policies: [] };
  if (list.policies.length === 0) return { key, label, message: t("csp.empty"), policies: [] };
  const policies = list.policies.map((policy, index) =>
    policyDetails(
      {
        policy,
        key: `${key}.${index}`,
        label: t("csp.policy")
          .replace("{mode}", label)
          .replace("{number}", String(index + 1)),
        reportOnly: mode === "reportOnly",
      },
      t,
    ),
  );
  return { key, label, policies };
}

/** What the rows of the policies do and do not say, for the kinds of rows there are. */
function scopeRows(policies: Policy[], t: Translate): FactRow[] {
  const hasHosts = policies.some((policy) => Object.keys(policy.hostSources).length > 0);
  const keys = [
    ...(policies.length > 0 ? ["csp.urlScope", "csp.sourceScope", "csp.duplicatesScope"] : []),
    ...(hasHosts ? ["csp.hostScope"] : []),
  ];
  return keys.map((key) => ({ key, label: t(`${key}Label`), value: t(key) }));
}

export function cspDetails(inventory: CspInventory, t: Translate): CspDetails {
  const lists = (["enforced", "reportOnly"] as const).flatMap((mode) => {
    const list = inventory[mode];
    return list === undefined ? [] : [{ mode, list }];
  });
  const policies = lists.flatMap(({ list }) => (typeof list === "string" ? [] : list.policies));
  return {
    modes: lists.map(({ mode, list }) => modeDetails(mode, list, t)),
    scope: scopeRows(policies, t),
  };
}

export function cspRows(inventory: CspInventory, t: Translate): FactRow[] {
  const details = cspDetails(inventory, t);
  return [
    ...details.modes.flatMap((mode) =>
      mode.message !== undefined
        ? [{ key: mode.key, label: mode.label, value: mode.message }]
        : mode.policies.flatMap((policy) => [
            ...policy.directives.map((directive) => directive.row),
            ...policy.facts,
          ]),
    ),
    ...details.scope,
  ];
}

export function cspCounts(inventory: CspInventory, t: Translate) {
  function count(list?: PolicyList) {
    return typeof list === "string" ? t("value.unassessed") : String(list?.policies.length ?? 0);
  }
  return t("csp.counts")
    .replace("{enforced}", count(inventory.enforced))
    .replace("{reported}", count(inventory.reportOnly));
}

// Explain coexistence in the saved list without inferring browser permissions.
function noneNote(values: string[], t: Translate): string {
  if (values.length < 2 || !values.includes("value.cspNone")) return "";
  return t(values.includes("value.otherExpressions") ? "csp.noneUnrecognized" : "csp.noneMixed");
}
