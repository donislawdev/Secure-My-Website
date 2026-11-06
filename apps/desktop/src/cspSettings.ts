import en from "../../../resources/en.json" with { type: "json" };

interface Policy {
  directives: Record<string, string[]>;
  otherDirectives: boolean;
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
  "value.cspStrictDynamic",
  "value.cspNonce",
  "value.cspHash",
  "value.httpScheme",
  "value.httpsScheme",
  "value.dataScheme",
  "value.otherExpressions",
  "value.emptyList",
]);

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPolicyList(list: unknown): list is PolicyList {
  if (list === "limit" || list === "unsupported") return true;
  if (!record(list) || !Array.isArray(list.policies) || list.policies.length > 32) return false;
  let categories = 0;
  let directives = 0;
  return list.policies.every((p: unknown) => {
    if (!record(p) || typeof p.otherDirectives !== "boolean" || !record(p.directives)) return false;
    const entries = Object.entries(p.directives);
    directives += entries.length + Number(p.otherDirectives);
    return (
      (entries.length > 0 || p.otherDirectives) &&
      directives <= 128 &&
      entries.every(([name, values]) => {
        if (!name.includes("-") || !Object.hasOwn(en, `fact.csp.${name}`) || !Array.isArray(values))
          return false;
        categories += values.length;
        return (
          values.length > 0 &&
          categories <= 128 &&
          new Set(values).size === values.length &&
          values.every((v) => sourceKeys.has(v)) &&
          (!values.includes("value.emptyList") || values.length === 1)
        );
      })
    );
  });
}

export function isCspInventory(value: unknown): value is CspInventory {
  return (
    record(value) &&
    (value.enforced !== undefined || value.reportOnly !== undefined) &&
    (value.enforced === undefined || isPolicyList(value.enforced)) &&
    (value.reportOnly === undefined || isPolicyList(value.reportOnly))
  );
}

export function cspRows(inventory: CspInventory, t: (key: string) => string) {
  const rows: { key: string; label: string; value: string }[] = [];
  for (const [mode, list] of [
    ["value.enforcement", inventory.enforced],
    ["value.reportOnly", inventory.reportOnly],
  ] as const) {
    if (list === undefined) continue;
    if (typeof list === "string" || !list.policies.length) {
      rows.push({
        key: mode,
        label: t(mode),
        value: t(typeof list === "string" ? `csp.${list}` : "csp.empty"),
      });
      continue;
    }
    list.policies.forEach((policy, index) => {
      const label = t("csp.policy")
        .replace("{mode}", t(mode))
        .replace("{number}", String(index + 1));
      const key = `${mode}.${index}`;
      for (const [name, values] of Object.entries(policy.directives)) {
        rows.push({
          key: `${key}.${name}`,
          label: t("csp.directive").replace("{policy}", label).replace("{name}", name),
          value: values.map(t).join(", "),
        });
      }
      if (policy.otherDirectives) rows.push({ key, label, value: t("csp.otherDirectives") });
    });
  }
  return rows;
}

export function cspCounts(inventory: CspInventory, t: (key: string) => string) {
  function count(list?: PolicyList) {
    return typeof list === "string" ? t("value.unassessed") : String(list?.policies.length ?? 0);
  }
  return t("csp.counts")
    .replace("{enforced}", count(inventory.enforced))
    .replace("{reported}", count(inventory.reportOnly));
}
