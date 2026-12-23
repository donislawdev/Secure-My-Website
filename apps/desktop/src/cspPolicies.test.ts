/** Policies as a saved report holds them, for the tests about Content-Security-Policy. */

import assert from "node:assert/strict";
import { test } from "node:test";
import { isCspInventory } from "./cspSettings.ts";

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

test("the policies these tests start from are ones a saved report may hold", () => {
  const valid = policyOf({ "script-src": ["value.cspSelf"] });
  assert.ok(isCspInventory(inBothModes([valid])));
  // Neither a policy with a part left out nor one with a part of another kind.
  assert.ok(!isCspInventory(inBothModes([{ directives: valid.directives }])));
  assert.ok(!isCspInventory(inBothModes([{ ...valid, hostSources: "none" }])));
});
