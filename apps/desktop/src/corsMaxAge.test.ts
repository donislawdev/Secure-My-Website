import assert from "node:assert/strict";
import { test } from "node:test";
import { isObservedSettings, settingRows } from "./observedSettings.ts";
import cases from "../../../crates/header-audit/tests/fixtures/cors-max-age.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const wrap = (corsMaxAge: unknown) => ({
  hsts: null,
  nosniff: null,
  framing: null,
  corsMaxAge,
  facts: [],
});

test("CORS max-age preserves exact seconds and explicit uncertainty in both languages", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    for (const c of cases) {
      const settings: unknown = wrap(c.expected);
      assert.ok(isObservedSettings(settings));
      const rows = settingRows("cors", settings, t);
      const value = rows.find((r) => r.key === "cors.maxAge")!.value;
      assert.equal(
        value,
        typeof c.expected === "object"
          ? t("cors.maxAgeSeconds").replace("{seconds}", c.expected.seconds)
          : t("cors.maxAge." + c.expected),
      );
      assert.ok(rows.some((r) => r.value === t("cors.maxAgeScope")));
      assert.equal(
        rows.some((r) => r.value === t("cors.maxAgeZeroNote")),
        typeof c.expected === "object" && c.expected.seconds === "0",
      );
      assert.deepEqual(settingRows("hsts", settings, t), []);
    }
  }
});

test("CORS max-age import rejects misleading numbers and preserves absent observations", () => {
  for (const bad of [
    "unknown",
    600,
    [],
    {},
    { seconds: 600 },
    { seconds: null },
    ...[
      "",
      "-1",
      "+1",
      "01",
      "1.0",
      "1e3",
      "1 ",
      "1\n",
      "18446744073709551616",
      "9".repeat(100),
    ].map((seconds) => ({ seconds })),
  ]) {
    assert.equal(isObservedSettings(wrap(bad)), false, JSON.stringify(bad));
  }
  for (const v of [null, undefined]) {
    const s = wrap(v);
    assert.ok(isObservedSettings(s));
    assert.deepEqual(
      settingRows("cors", s, (k) => k),
      [],
    );
  }
  // The same exact decimal rule protects HSTS after sharing the validator.
  for (const seconds of ["0", "18446744073709551615", "01", "18446744073709551616"]) {
    assert.equal(
      isObservedSettings({
        ...wrap(null),
        hsts: { maxAgeSeconds: seconds, includeSubdomains: false },
      }),
      isObservedSettings(wrap({ seconds })),
    );
  }
});
