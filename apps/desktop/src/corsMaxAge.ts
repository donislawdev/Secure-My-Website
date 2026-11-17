import { isDecimalSeconds } from "./decimalSeconds.ts";

export type CorsMaxAge = "missing" | "invalid" | "repeated" | "exceedsRange" | { seconds: string };

export function isCorsMaxAge(value: unknown): value is CorsMaxAge {
  return (
    value === "missing" ||
    value === "invalid" ||
    value === "repeated" ||
    value === "exceedsRange" ||
    (typeof value === "object" &&
      value !== null &&
      !Array.isArray(value) &&
      "seconds" in value &&
      isDecimalSeconds(value.seconds))
  );
}

export function corsMaxAgeRows(age: CorsMaxAge, t: (key: string) => string) {
  const rows = [
    {
      key: "cors.maxAge",
      label: t("cors.maxAge"),
      value:
        typeof age === "object"
          ? t("cors.maxAgeSeconds").replace("{seconds}", age.seconds)
          : t("cors.maxAge." + age),
    },
  ];
  if (typeof age === "object" && age.seconds === "0")
    rows.push({
      key: "cors.maxAgeZero",
      label: t("cors.maxAgeMeaning"),
      value: t("cors.maxAgeZeroNote"),
    });
  else if (age === "invalid")
    rows.push({
      key: "cors.maxAgeInvalid",
      label: t("cors.maxAgeMeaning"),
      value: t("cors.maxAgeInvalidNote"),
    });
  rows.push({
    key: "cors.maxAgeScope",
    label: t("cors.maxAgeScopeLabel"),
    value: t("cors.maxAgeScope"),
  });
  return rows;
}
