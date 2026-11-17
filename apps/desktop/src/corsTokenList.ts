export type CorsTokenList = "missing" | "invalid" | "limited" | { names: string[] };

export function isCorsTokenList(value: unknown, caseSensitive = false): value is CorsTokenList {
  if (typeof value === "string") return ["missing", "invalid", "limited"].includes(value);
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  if (Object.keys(value).length !== 1 || !("names" in value) || !Array.isArray(value.names))
    return false;
  const names: unknown[] = value.names;
  if (names.length > 64 || new Set(names).size !== names.length) return false;
  let bytes = 0;
  return names.every((name) => {
    if (
      typeof name !== "string" ||
      !/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(name) ||
      (!caseSensitive && name !== name.toLowerCase())
    )
      return false;
    bytes += name.length;
    return bytes <= 2048;
  });
}
