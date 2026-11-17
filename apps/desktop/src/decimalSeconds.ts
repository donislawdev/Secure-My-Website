/** Canonical unsigned 64-bit seconds, without conversion to a JS number. */
export function isDecimalSeconds(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^(?:0|[1-9][0-9]{0,19})$/.test(value) &&
    (value.length < 20 || value <= "18446744073709551615")
  );
}
