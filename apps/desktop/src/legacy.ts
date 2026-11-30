/** Inspected headers, in report order. Mirrors LegacyHeader::ALL in Rust. */
export const legacyHeaders = [
  "X-XSS-Protection",
  "Public-Key-Pins",
  "Public-Key-Pins-Report-Only",
  "Expect-CT",
  "Feature-Policy",
] as const;
export type LegacyHeader = (typeof legacyHeaders)[number];

/** What one X-XSS-Protection field asks for. Mirrors XssMode in Rust. */
export const xssModes = ["off", "filter", "block", "unreadable"] as const;
export type XssMode = (typeof xssModes)[number];

/** Outdated security headers of the final response. Mirrors LegacyHeaders in Rust. */
export interface LegacyHeaders {
  headers: LegacyHeader[];
  /** Present exactly when the response sent X-XSS-Protection. */
  xssProtection?: { modes: XssMode[]; repeated: boolean };
}

/** Resource key that says what each header does, or did. */
const headerKeys: Record<LegacyHeader, string> = {
  "X-XSS-Protection": "legacy.xss.browsers",
  "Public-Key-Pins": "legacy.publicKeyPins",
  "Public-Key-Pins-Report-Only": "legacy.publicKeyPinsReportOnly",
  "Expect-CT": "legacy.expectCt",
  "Feature-Policy": "legacy.featurePolicy",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const order = (header: unknown) => (legacyHeaders as readonly unknown[]).indexOf(header);

/** The same shapes the Rust reader accepts. */
export function isLegacyHeaders(value: unknown): value is LegacyHeaders {
  if (!isRecord(value)) return false;
  const { headers, xssProtection } = value;
  if (
    !Array.isArray(headers) ||
    headers.length === 0 ||
    !headers.every((h, i) => order(h) >= 0 && (i === 0 || order(headers[i - 1]) < order(h)))
  )
    return false;
  const xss = headers.includes("X-XSS-Protection");
  if (xssProtection == null) return !xss;
  if (!xss || !isRecord(xssProtection)) return false;
  const { modes, repeated } = xssProtection;
  return (
    typeof repeated === "boolean" &&
    Array.isArray(modes) &&
    modes.length > 0 &&
    modes.every((m) => (xssModes as readonly unknown[]).includes(m)) &&
    new Set(modes).size === modes.length &&
    (repeated || modes.length === 1)
  );
}

/** One row per header with what it means, as lines. Mirrors LegacyHeaders::display_rows. */
export function legacyRows(legacy: LegacyHeaders, t: (key: string) => string) {
  return legacy.headers.map((header) => {
    const lines: string[] = [];
    if (header === "X-XSS-Protection" && legacy.xssProtection) {
      lines.push(...legacy.xssProtection.modes.map((mode) => t(`legacy.xss.${mode}`)));
      if (legacy.xssProtection.repeated) lines.push(t("legacy.xss.repeated"));
    }
    lines.push(t(headerKeys[header]));
    return { key: `legacy.${header}`, label: header, value: lines.join("\n") };
  });
}
