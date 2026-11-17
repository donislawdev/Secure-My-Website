import { isCorsTokenList, type CorsTokenList } from "./corsTokenList.ts";
export type CorsExposure = CorsTokenList;

export function isCorsExposure(value: unknown): value is CorsExposure {
  return isCorsTokenList(value);
}

export function corsExposureRows(exposure: CorsExposure, t: (key: string) => string) {
  const entries: [string, string][] = [
    [
      "cors.exposeHeader",
      t(typeof exposure === "string" ? "cors.expose." + exposure : "cors.expose.parsed"),
    ],
  ];
  if (typeof exposure === "object") {
    const names = exposure.names;
    entries.push(["cors.exposeNames", names.length ? names.join(", ") : t("cors.exposeEmpty")]);
    if (names.includes("*")) entries.push(["cors.exposeWildcard", t("cors.exposeWildcardNote")]);
    if (names.some((name) => ["*", "set-cookie", "set-cookie2"].includes(name)))
      entries.push(["cors.exposeForbidden", t("cors.exposeForbiddenNote")]);
  }
  entries.push(["cors.exposeMeaning", t("cors.exposeScope")]);
  return entries.map(([key, value]) => ({ key, label: t(key), value }));
}
