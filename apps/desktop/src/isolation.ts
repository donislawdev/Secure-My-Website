/** Inspected headers in report order, with the values each one applies. Mirrors IsolationHeader in Rust. */
export const isolationHeaders = [
  {
    field: "opener",
    name: "Cross-Origin-Opener-Policy",
    family: "opener",
    reportOnly: false,
    values: ["unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups"],
  },
  {
    field: "openerReportOnly",
    name: "Cross-Origin-Opener-Policy-Report-Only",
    family: "opener",
    reportOnly: true,
    values: ["unsafe-none", "same-origin-allow-popups", "same-origin"],
  },
  {
    field: "embedder",
    name: "Cross-Origin-Embedder-Policy",
    family: "embedder",
    reportOnly: false,
    values: ["unsafe-none", "require-corp", "credentialless"],
  },
  {
    field: "embedderReportOnly",
    name: "Cross-Origin-Embedder-Policy-Report-Only",
    family: "embedder",
    reportOnly: true,
    values: ["unsafe-none", "require-corp", "credentialless"],
  },
  {
    field: "resource",
    name: "Cross-Origin-Resource-Policy",
    family: "resource",
    reportOnly: false,
    values: ["same-origin", "same-site", "cross-origin"],
  },
] as const;

type IsolationHeader = (typeof isolationHeaders)[number];
export type IsolationField = IsolationHeader["field"];

/** What a browser makes of one header. Mirrors IsolationDeclaration in Rust. */
export type IsolationDeclaration = "missing" | "repeated" | "unrecognized" | { value: string };

/** Cross-origin isolation headers of the final response. Mirrors IsolationPolicies in Rust. */
export type IsolationPolicies = Record<IsolationField, IsolationDeclaration> & {
  /** HTTPS or localhost. Otherwise browsers ignore the opener and embedder policies. */
  secureContext: boolean;
};

/** Resource key part for each value. */
const valueKeys: Record<string, string> = {
  "unsafe-none": "unsafeNone",
  "same-origin": "sameOrigin",
  "same-origin-allow-popups": "sameOriginAllowPopups",
  "noopener-allow-popups": "noopenerAllowPopups",
  "require-corp": "requireCorp",
  credentialless: "credentialless",
  "same-site": "sameSite",
  "cross-origin": "crossOrigin",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isDeclaration(value: unknown, accepted: readonly string[]): boolean {
  if (value === "missing" || value === "repeated" || value === "unrecognized") return true;
  if (!isRecord(value)) return false;
  const keys = Object.keys(value);
  return (
    keys.length === 1 &&
    keys[0] === "value" &&
    typeof value.value === "string" &&
    accepted.includes(value.value)
  );
}

/** The same shapes the Rust reader accepts. Unknown fields are ignored, as in Rust. */
export function isIsolationPolicies(value: unknown): value is IsolationPolicies {
  return (
    isRecord(value) &&
    typeof value.secureContext === "boolean" &&
    isolationHeaders.every((header) => isDeclaration(value[header.field], header.values))
  );
}

/** A declared value with an effect that browsers do not apply without a secure context. */
function ignoredWithoutSecureContext(policies: IsolationPolicies, header: IsolationHeader) {
  const declaration = policies[header.field];
  return (
    !policies.secureContext &&
    header.family !== "resource" &&
    typeof declaration === "object" &&
    declaration.value !== "unsafe-none"
  );
}

/** One row per header with what it means, as lines. Mirrors IsolationPolicies::display_rows. */
export function isolationRows(policies: IsolationPolicies, t: (key: string) => string) {
  return isolationHeaders.flatMap((header) => {
    const declaration = policies[header.field];
    if (header.reportOnly && declaration === "missing") return [];
    const lines: string[] = [];
    if (header.reportOnly) lines.push(t("isolation.reportOnly"));
    if (typeof declaration === "object")
      lines.push(t(`isolation.${header.family}.${valueKeys[declaration.value]}`));
    else if (declaration === "missing") lines.push(t(`isolation.${header.family}.missing`));
    else lines.push(t(`isolation.${declaration}`));
    if (ignoredWithoutSecureContext(policies, header)) lines.push(t("isolation.insecure"));
    return [{ key: `isolation.${header.name}`, label: header.name, value: lines.join("\n") }];
  });
}

/** Whether the response sent any of the headers. */
export function sendsIsolationHeaders(policies: IsolationPolicies) {
  return isolationHeaders.some((header) => policies[header.field] !== "missing");
}
