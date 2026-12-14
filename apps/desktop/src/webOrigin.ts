/** An http or https origin in the form the audit writes it. Mirrors supported_origin in Rust. */
export function isWebOrigin(value: string): boolean {
  if (value.length > 4096) return false;
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || url.protocol === "http:") && url.origin === value;
  } catch {
    return false;
  }
}
