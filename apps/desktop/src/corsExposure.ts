export type CorsExposure = "missing" | "invalid" | "limited" | { names: string[] };

export function isCorsExposure(value: unknown): value is CorsExposure {
  if (typeof value === "string") return ["missing", "invalid", "limited"].includes(value);
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  if (Object.keys(value).length !== 1 || !("names" in value) || !Array.isArray(value.names))
    return false;
  const names: unknown[] = value.names;
  if (names.length > 64 || new Set(names).size !== names.length) return false;
  let bytes = 0;
  return names.every((name) => {
    if (typeof name !== "string" || !/^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(name)) return false;
    bytes += name.length;
    return bytes <= 2048;
  });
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
