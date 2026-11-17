import { isCorsTokenList, type CorsTokenList } from "./corsTokenList.ts";
import { corsRequestNotes } from "./corsRequestNotes.ts";

export interface CorsRequestLists {
  methods: CorsTokenList;
  headers: CorsTokenList;
}

export function isCorsRequestLists(value: unknown): value is CorsRequestLists {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    "methods" in value &&
    "headers" in value &&
    isCorsTokenList(value.methods, true) &&
    isCorsTokenList(value.headers)
  );
}

export function corsRequestRows(lists: CorsRequestLists, t: (key: string) => string) {
  const rows: { key: string; label: string; value: string }[] = [];
  const facts: { labelKey: string; valueKey: string }[] = [];
  for (const [key, list] of [
    ["fact.cors.methods", lists.methods],
    ["fact.cors.headers", lists.headers],
  ] as const) {
    const value =
      typeof list === "object"
        ? list.names.length
          ? list.names.join(", ")
          : t("cors.listEmpty")
        : t(
            {
              missing: "cors.listMissing",
              invalid: "cors.listInvalid",
              limited: "cors.listLimited",
            }[list],
          );
    rows.push({ key, label: t(key), value });
    if (typeof list === "object") {
      for (const [name, valueKey] of [
        ["*", "value.wildcard"],
        ["authorization", "value.authorization"],
      ] as const) {
        if (list.names.includes(name)) facts.push({ labelKey: key, valueKey });
      }
    }
  }
  const notes = corsRequestNotes(facts, t);
  if (notes.length) rows.push(...notes);
  else
    rows.push({
      key: "cors.requestScope",
      label: t("cors.requestScope"),
      value: t("cors.requestScopeNote"),
    });
  return rows;
}
