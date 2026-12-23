import assert from "node:assert/strict";
import { test } from "node:test";
import { isObservedSettings, settingRows } from "./observedSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/domain-checks.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

/** The settings a report keeps the cases under, and the id of their check. */
const ids = { mtaSts: "mtasts", dnssec: "dnssec", ipv6: "ipv6", oldTls: "https" } as const;

test("the window reads the same checks of a domain and a host as the engine and shows the same rows", () => {
  for (const setting of Object.keys(ids) as (keyof typeof ids)[]) {
    assert.ok(cases[setting].length > 15, setting);
    for (const { name, value, rows } of cases[setting]) {
      const settings: unknown = { hsts: null, nosniff: null, framing: null, facts: [] };
      Object.assign(settings as object, { [setting]: value });
      assert.equal(isObservedSettings(settings), rows !== null, `${setting}: ${name}`);
      if (rows === null || !isObservedSettings(settings)) continue;
      for (const dictionary of [en, pl]) {
        const t = (key: string) => {
          assert.ok(Object.hasOwn(dictionary, key), key);
          return (dictionary as Record<string, string>)[key]!;
        };
        const shown = settingRows(ids[setting], settings, t);
        assert.deepEqual(
          shown.map((row) => row.key),
          rows.map(([key]) => key),
          `${setting}: ${name}`,
        );
        for (const row of shown) assert.doesNotMatch(row.value, /\{\w+\}/);
        if (dictionary === en) {
          assert.deepEqual(
            shown.map((row) => row.value),
            rows.map(([, text]) => text),
            `${setting}: ${name}`,
          );
        }
      }
    }
  }
});
