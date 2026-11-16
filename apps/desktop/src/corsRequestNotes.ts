import type { ObservedSettings } from "./observedSettings.ts";

export function corsRequestNotes(facts: ObservedSettings["facts"], t: (key: string) => string) {
  const rows: { key: string; label: string; value: string }[] = [];
  for (const [label, key, note] of [
    ["fact.cors.methods", "cors.requestMethodsWildcard", "cors.requestMethodsWildcardNote"],
    ["fact.cors.headers", "cors.requestHeadersWildcard", "cors.requestHeadersWildcardNote"],
  ] as const) {
    const has = (value: string) => facts?.some((f) => f.labelKey === label && f.valueKey === value);
    // Conflicting saved states cannot establish a parsed wildcard list.
    if (
      !has("value.wildcard") ||
      ["value.unassessed", "value.undeclared", "value.emptyList"].some(has)
    )
      continue;
    rows.push({ key, label: t(key), value: t(note) });
    if (label === "fact.cors.headers") {
      const key = "cors.requestAuthorization";
      rows.push({
        key,
        label: t(key),
        value: t(
          has("value.authorization")
            ? "cors.requestAuthorizationListed"
            : "cors.requestAuthorizationRequired",
        ),
      });
    }
  }
  if (rows.length) {
    const key = "cors.requestScope";
    rows.push({ key, label: t(key), value: t("cors.requestScopeNote") });
  }
  return rows;
}
