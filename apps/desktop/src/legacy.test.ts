import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import cases from "../../../crates/header-audit/tests/fixtures/legacy-headers.json" with { type: "json" };
import {
  isLegacyHeaders,
  legacyHeaders,
  legacyRows,
  xssModes,
  type LegacyHeaders,
} from "./legacy.ts";
import { evidenceNote } from "./checks.ts";
import { isObservedSettings, settingRows, settingState } from "./observedSettings.ts";

const dictionaries = [en, pl] as Record<string, string>[];
const empty = { facts: [], hsts: null, nosniff: null, framing: null };

test("outdated headers open in the same shapes the Rust reader accepts", () => {
  // The Rust rule tests and import contract read the same file.
  assert.ok(cases.filter((c) => !c.valid).length >= 19);
  for (const c of cases) {
    assert.equal(isLegacyHeaders(c.legacy), c.valid, c.name);
    assert.equal(isObservedSettings({ ...empty, legacy: c.legacy }), c.valid, c.name);
  }
  // A report without outdated headers still opens, as it does in Rust.
  assert.ok(isObservedSettings(empty));
  assert.ok(isObservedSettings({ ...empty, legacy: null }));
});

test("rows name each header with its settings and what it does in both languages", () => {
  const legacy: LegacyHeaders = {
    headers: [...legacyHeaders],
    xssProtection: { modes: [...xssModes], repeated: true },
  };
  assert.ok(isLegacyHeaders(legacy));
  for (const dictionary of dictionaries) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return dictionary[key]!;
    };
    const rows = legacyRows(legacy, t);
    assert.deepEqual(
      rows.map((row) => row.label),
      [...legacyHeaders],
    );
    assert.deepEqual(rows[0]!.value.split("\n"), [
      t("legacy.xss.off"),
      t("legacy.xss.filter"),
      t("legacy.xss.block"),
      t("legacy.xss.unreadable"),
      t("legacy.xss.repeated"),
      t("legacy.xss.browsers"),
    ]);
    assert.deepEqual(
      rows.slice(1).map((row) => row.value),
      [
        t("legacy.publicKeyPins"),
        t("legacy.publicKeyPinsReportOnly"),
        t("legacy.expectCt"),
        t("legacy.featurePolicy"),
      ],
    );
    assert.equal(new Set(rows.map((row) => row.key)).size, rows.length);
    const once = legacyRows(
      { headers: ["X-XSS-Protection"], xssProtection: { modes: ["off"], repeated: false } },
      t,
    );
    assert.equal(once[0]!.value, `${t("legacy.xss.off")}\n${t("legacy.xss.browsers")}`);
    const settings = { ...empty, legacy };
    assert.deepEqual(settingRows("legacy", settings, t), rows);
    assert.deepEqual(settingRows("cache", settings, t), []);
  }
});

test("the state says whether an outdated header was sent, and the scope note always shows", () => {
  const finding = {
    id: "legacy",
    status: "pass" as const,
    titleKey: "check.legacy",
    detailKey: "detail.legacyNone",
    guidanceKey: "guidance.legacyNone",
  };
  assert.equal(settingState(finding, empty), "state.absent");
  assert.equal(evidenceNote("legacy", 0), "legacy.scope");
  for (const key of [
    "detail.legacyXss",
    "detail.legacyXssOff",
    "detail.legacyUnused",
    "detail.legacyNone",
  ]) {
    for (const dictionary of dictionaries) {
      for (const prefix of ["detail.", "observed.", "guidance."])
        assert.ok(
          Object.hasOwn(
            dictionary,
            prefix === "guidance." && key === "detail.legacyXss"
              ? "guidance.legacy"
              : key.replace("detail.", prefix),
          ),
          key,
        );
    }
    if (key !== "detail.legacyNone")
      assert.equal(settingState({ ...finding, detailKey: key }, empty), "state.present");
  }
});
