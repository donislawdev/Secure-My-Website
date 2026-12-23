/** Policies as a saved report holds them, for the tests about Content-Security-Policy. */

/** One policy with these directives. What a test is not about stays empty. */
export function policyOf<Directives extends Record<string, readonly string[]>>(
  directives: Directives,
) {
  return { directives, otherDirectives: false, hostSources: {}, duplicateDirectives: {} };
}

/** The same policies enforced and in Report-Only, read back from a file. */
export function inBothModes(policies: readonly unknown[]): unknown {
  return JSON.parse(JSON.stringify({ enforced: { policies }, reportOnly: { policies } }));
}
