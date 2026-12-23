import { isCorsTokenList, type CorsTokenList } from "./corsTokenList.ts";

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

type Row = { key: string; label: string; value: string };

function lists(list: CorsTokenList, name: string) {
  return typeof list === "object" && list.names.includes(name);
}

/**
 * Explains wildcards, which Fetch ignores for requests with credentials.
 * A wildcard never covers Authorization, so the note says whether it is listed.
 */
export function corsRequestNotes(requests: CorsRequestLists, t: (key: string) => string): Row[] {
  const row = (key: string, value: string) => ({ key, label: t(key), value: t(value) });
  const rows: Row[] = [];
  if (lists(requests.methods, "*"))
    rows.push(row("cors.requestMethodsWildcard", "cors.requestMethodsWildcardNote"));
  if (lists(requests.headers, "*")) {
    rows.push(
      row("cors.requestHeadersWildcard", "cors.requestHeadersWildcardNote"),
      row(
        "cors.requestAuthorization",
        lists(requests.headers, "authorization")
          ? "cors.requestAuthorizationListed"
          : "cors.requestAuthorizationRequired",
      ),
    );
  }
  return rows;
}

const UNREAD_LISTS = {
  missing: "cors.listMissing",
  invalid: "cors.listInvalid",
  limited: "cors.listLimited",
} as const;

function listText(list: CorsRequestLists["methods"], t: (key: string) => string): string {
  if (typeof list !== "object") return t(UNREAD_LISTS[list]);
  return list.names.length ? list.names.join(", ") : t("cors.listEmpty");
}

export function corsRequestRows(requests: CorsRequestLists, t: (key: string) => string) {
  const rows: Row[] = [];
  for (const [key, list] of [
    ["fact.cors.methods", requests.methods],
    ["fact.cors.headers", requests.headers],
  ] as const) {
    rows.push({ key, label: t(key), value: listText(list, t) });
  }
  rows.push(...corsRequestNotes(requests, t), {
    key: "cors.requestScope",
    label: t("cors.requestScope"),
    value: t("cors.requestScopeNote"),
  });
  return rows;
}
