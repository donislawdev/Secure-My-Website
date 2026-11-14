import en from "../../../resources/en.json" with { type: "json" };
import { cspSourceNotes } from "./cspSelection.ts";

interface Policy {
  directives: Record<string, string[]>;
  otherDirectives: boolean;
  hostSources?: Record<string, HostSource[]>;
  duplicateDirectives?: Record<string, number>;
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

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPolicyList(list: unknown): list is PolicyList {
  if (list === "limit" || list === "unsupported") return true;
  if (!record(list) || !Array.isArray(list.policies) || list.policies.length > 32) return false;
  let categories = 0;
  let directives = 0;
  let hostCount = 0;
  let hostBytes = 0;
  return list.policies.every((p: unknown) => {
    if (!record(p) || typeof p.otherDirectives !== "boolean" || !record(p.directives)) return false;
    if (p.duplicateDirectives !== undefined) {
      if (!record(p.duplicateDirectives)) return false;
      for (const [name, count] of Object.entries(p.duplicateDirectives)) {
        if (
          !Object.hasOwn(p.directives, name) ||
          typeof count !== "number" ||
          !Number.isInteger(count) ||
          count < 1 ||
          count >= 128
        )
          return false;
        directives += count;
        if (directives > 128) return false;
      }
    }
    if (p.hostSources !== undefined) {
      if (!record(p.hostSources)) return false;
      for (const [name, sources] of Object.entries(p.hostSources)) {
        if (
          !Object.hasOwn(p.directives, name) ||
          !Array.isArray(p.directives[name]) ||
          !p.directives[name].includes("value.cspHosts") ||
          !Array.isArray(sources) ||
          !sources.length
        )
          return false;
        const seen = new Set<string>();
        for (const host of sources) {
          if (
            !record(host) ||
            typeof host.source !== "string" ||
            typeof host.pathOmitted !== "boolean"
          )
            return false;
          hostCount++;
          hostBytes += host.source.length;
          if (hostCount > 64 || hostBytes > 2048 || !isHostSource(host.source, host.pathOmitted))
            return false;
          const key = `${host.source}/${host.pathOmitted}`;
          if (seen.has(key)) return false;
          seen.add(key);
        }
      }
    }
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
          (!values.includes("value.cspHosts") ||
            (record(p.hostSources) && Object.hasOwn(p.hostSources, name))) &&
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

// A saved projection has no path, credentials, query, fragment or nonce payload.
// Preserve explicit ports, trailing dots and a missing scheme exactly as stored.
function isHostSource(source: string, pathOmitted: boolean) {
  if (!source || (source === "*" && !pathOmitted) || source !== source.toLowerCase()) return false;
  return /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:\*|(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.?)(?::(?:[0-9]+|\*))?$/.test(
    source,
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
      const notes = cspSourceNotes(policy.directives, t);
      for (const [name, values] of Object.entries(policy.directives)) {
        rows.push({
          key: `${key}.${name}`,
          label: t("csp.directive").replace("{policy}", label).replace("{name}", name),
          value:
            values
              .map((key) =>
                key === "value.cspHosts"
                  ? (policy.hostSources?.[name]
                      ?.map((host) =>
                        host.pathOmitted
                          ? t("csp.hostPathOmitted").replace("{source}", host.source)
                          : host.source,
                      )
                      .join(", ") ?? t("value.unassessed"))
                  : t(key),
              )
              .join(", ") +
            noneNote(values, t) +
            (notes.directives.get(name) ?? ""),
        });
      }
      if (policy.otherDirectives) rows.push({ key, label, value: t("csp.otherDirectives") });
      if (notes.absent !== undefined)
        rows.push({
          key: `${key}.source.absent`,
          label: t("csp.sourceAbsent").replace("{policy}", label),
          value: notes.absent,
        });
      const repeats = policy.duplicateDirectives;
      rows.push({
        key: `${key}.duplicates`,
        label: t("csp.duplicatesLabel").replace("{policy}", label),
        value:
          repeats === undefined
            ? t("csp.duplicatesUnrecorded")
            : Object.keys(repeats).length === 0
              ? t("csp.duplicatesNone")
              : Object.entries(repeats)
                  .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
                  .map(([name, count]) =>
                    t("csp.duplicateCount")
                      .replace("{name}", name)
                      .replace("{count}", String(count)),
                  )
                  .join(", "),
      });
    });
  }
  if (
    [inventory.enforced, inventory.reportOnly].some(
      (list) => typeof list === "object" && list.policies.length,
    )
  ) {
    rows.push({
      key: "csp.sourceScope",
      label: t("csp.sourceScopeLabel"),
      value: t("csp.sourceScope"),
    });
    rows.push({
      key: "csp.duplicatesScope",
      label: t("csp.duplicatesScopeLabel"),
      value: t("csp.duplicatesScope"),
    });
  }
  if (
    [inventory.enforced, inventory.reportOnly].some(
      (list) =>
        typeof list === "object" &&
        list.policies.some((p) => p.hostSources && Object.keys(p.hostSources).length),
    )
  ) {
    rows.push({ key: "csp.hostScope", label: t("csp.hostScopeLabel"), value: t("csp.hostScope") });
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

// Explain coexistence in the saved list without inferring browser permissions.
function noneNote(values: string[], t: (key: string) => string): string {
  if (values.length < 2 || !values.includes("value.cspNone")) return "";
  return (
    "\n" + t(values.includes("value.otherExpressions") ? "csp.noneUnrecognized" : "csp.noneMixed")
  );
}
