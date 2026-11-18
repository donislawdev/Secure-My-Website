export type DeclaredContentType =
  "missing" | "repeated" | "unsupported" | "limited" | { mediaType: string };

const stateKeys = {
  missing: "observed.absent",
  repeated: "observed.repeated",
  unsupported: "contentType.unsupported",
  limited: "contentType.limited",
} as const;

export function isDeclaredContentType(value: unknown): value is DeclaredContentType {
  if (typeof value === "string") return Object.hasOwn(stateKeys, value);
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    Object.keys(value).length !== 1 ||
    !("mediaType" in value)
  )
    return false;
  const name = value.mediaType;
  return (
    typeof name === "string" &&
    name.length <= 255 &&
    /^[a-z0-9!#$%&'*+.^_`|~-]+\/[a-z0-9!#$%&'*+.^_`|~-]+$/.test(name)
  );
}

export function contentTypeText(declared: DeclaredContentType, t: (key: string) => string) {
  return typeof declared === "string" ? t(stateKeys[declared]) : declared.mediaType;
}
