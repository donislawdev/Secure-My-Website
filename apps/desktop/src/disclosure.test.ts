import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import catalog from "../../../resources/disclosure-headers.json" with { type: "json" };
import cases from "../../../crates/header-audit/tests/fixtures/disclosure-inventories.json" with { type: "json" };
import {
  disclosureRows,
  disclosureTable,
  isDisclosureInventory,
  revealKeys,
  type DisclosureInventory,
} from "./disclosure.ts";
import { evidenceNote } from "./checks.ts";
import { isObservedSettings, settingRows, settingState } from "./observedSettings.ts";

const dictionaries = [en, pl] as Record<string, string>[];

test("disclosure inventories open in the same shapes the Rust reader accepts", () => {
  // The Rust import contract reads the same file.
  assert.ok(cases.filter((c) => !c.valid).length >= 30);
  for (const c of cases) {
    assert.equal(isDisclosureInventory(c.inventory), c.valid, c.name);
    const settings = { facts: [], hsts: null, nosniff: null, framing: null };
    assert.equal(isObservedSettings({ ...settings, disclosure: c.inventory }), c.valid, c.name);
  }
  // 88 headers, then the page's generator meta element.
  assert.equal(catalog.length, 89);
  assert.equal(catalog.at(-1)?.name, '<meta name="generator">');
  assert.ok(catalog.every((entry) => ["software", "component"].includes(entry.kind)));
});

test("the table shows each value or why it is missing, and redirect-only headers", () => {
  const inventory: DisclosureInventory = {
    observed: 5,
    records: [
      { header: "Server", value: "nginx/1.24.0", reveals: "version", finalResponse: false },
      { header: "X-Generator", value: null, reveals: "software", finalResponse: true },
      { header: "X-BEServer", value: null, reveals: "component", finalResponse: true },
    ],
  };
  assert.ok(isDisclosureInventory(inventory));
  for (const dictionary of dictionaries) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return dictionary[key]!;
    };
    assert.deepEqual(disclosureTable(inventory, t), [
      {
        key: "0",
        header: "Server",
        value: "nginx/1.24.0",
        recorded: true,
        reveals: `${t("disclosure.version")}\n${t("disclosure.redirectOnly")}`,
      },
      {
        key: "1",
        header: "X-Generator",
        value: t("disclosure.valueWithheld"),
        recorded: false,
        reveals: t("disclosure.software"),
      },
      {
        key: "2",
        header: "X-BEServer",
        value: t("disclosure.valueNotKept"),
        recorded: false,
        reveals: t("disclosure.component"),
      },
    ]);
    assert.deepEqual(disclosureRows(inventory, t), [
      { key: "disclosure.fields", label: t("disclosure.fields"), value: "5" },
      { key: "disclosure.omitted", label: t("disclosure.omitted"), value: "2" },
    ]);
    const settings = { facts: [], hsts: null, nosniff: null, framing: null, disclosure: inventory };
    assert.deepEqual(settingRows("disclosure", settings, t), disclosureRows(inventory, t));
    for (const key of Object.values(revealKeys)) assert.ok(Object.hasOwn(dictionary, key));
    for (const key of [
      "check.disclosure",
      "disclosure.scope",
      "disclosure.header",
      "disclosure.value",
      "disclosure.reveals",
    ])
      assert.ok(Object.hasOwn(dictionary, key), key);
  }
});

test("every disclosure result has a state, a summary and guidance, and the scope always shows", () => {
  const settings = { facts: [], hsts: null, nosniff: null, framing: null };
  for (const [detail, state, guidance] of [
    ["detail.disclosureNone", "state.absent", "guidance.disclosureNone"],
    ["detail.disclosureVersion", "state.present", "guidance.disclosure"],
    ["detail.disclosureSoftware", "state.present", "guidance.disclosureSoftware"],
  ] as const) {
    const finding = {
      id: "disclosure",
      status: "info" as const,
      titleKey: "check.disclosure",
      detailKey: detail,
      guidanceKey: guidance,
    };
    assert.equal(settingState(finding, settings), state);
    for (const dictionary of dictionaries) {
      for (const key of [detail, guidance, detail.replace("detail.", "observed.")])
        assert.ok(Object.hasOwn(dictionary, key), key);
    }
  }
  assert.equal(evidenceNote("disclosure", 0), "disclosure.scope");
  assert.equal(evidenceNote("cookies", 0), "cookie.scope");
  assert.equal(evidenceNote("cors", 0), undefined);
  assert.equal(evidenceNote("cors", 1), "finding.corsDeclarations");
  assert.equal(evidenceNote("hsts", 3), undefined);
});
