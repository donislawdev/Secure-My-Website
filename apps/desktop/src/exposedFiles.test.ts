import assert from "node:assert/strict";
import { test } from "node:test";
import { evidenceNote, isObservedSettings, settingRows, settingState } from "./observedSettings.ts";
import { EXPOSED_FILES } from "./exposedFiles.ts";
import { checkIds, type Finding } from "./model.ts";
import cases from "../../../crates/header-audit/tests/fixtures/exposed-files.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const wrap = (exposedFiles: unknown) => ({
  hsts: null,
  nosniff: null,
  framing: null,
  exposedFiles,
  facts: [],
});

test("the desktop reads back exactly the exposed-file answers the Rust import accepts", () => {
  assert.ok(cases.filter((c) => !c.valid).length > 15);
  for (const c of cases) assert.equal(isObservedSettings(wrap(c.files)), c.valid, c.name);
});

test("the list of files is the one the engine sends, and the check is the last one", () => {
  assert.deepEqual(
    EXPOSED_FILES.map((f) => f.path),
    [
      "/.env",
      "/.env.local",
      "/.env.production",
      "/.env.bak",
      "/.git/HEAD",
      "/.git/config",
      "/.git-credentials",
      "/.htpasswd",
      "/wp-config.php.bak",
      "/wp-config.php~",
      "/.npmrc",
      "/sftp-config.json",
      "/.vscode/sftp.json",
      "/.hg/requires",
      "/.svn/wc.db",
      "/server-status",
      "/server-info",
      "/phpinfo.php",
      "/actuator/env",
      "/actuator",
      "/elmah.axd",
      "/.DS_Store",
    ],
  );
  assert.equal(checkIds.at(-1), "exposedfiles");
});

test("exposed-file rows name each file asked and the files not asked in both languages", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    const found = cases.find((c) => c.name === "two files found")!;
    const settings: unknown = wrap(found.files);
    assert.ok(isObservedSettings(settings));
    const rows = settingRows("exposedfiles", settings, t);
    assert.deepEqual(
      rows.map((r) => r.label),
      [t("exposedFiles.origin"), ...EXPOSED_FILES.map((f) => f.path)],
    );
    assert.equal(rows[0]!.value, "https://shop.test");
    const row = (path: string) => rows.find((r) => r.label === path)!.value;
    assert.ok(row("/.git/HEAD").includes(t("exposedFiles.foundGitHead")), row("/.git/HEAD"));
    assert.ok(row("/.DS_Store").includes("206"), row("/.DS_Store"));

    const fresh = cases.find((c) => c.name === "new files found")!;
    const more: unknown = wrap(fresh.files);
    assert.ok(isObservedSettings(more));
    const moreRows = settingRows("exposedfiles", more, t);
    const value = (path: string) => moreRows.find((r) => r.label === path)!.value;
    assert.ok(value("/actuator").includes(t("exposedFiles.foundActuator")), value("/actuator"));
    // A 2xx answer that is not the file answered, so it is not "not downloadable".
    assert.equal(value("/.npmrc"), t("exposedFiles.answered").replace("{status}", "200"));
    assert.ok(
      rows.every((r) => !r.value.includes("{")),
      JSON.stringify(rows),
    );
    assert.equal(evidenceNote("exposedfiles", rows.length), "exposedFiles.scope");

    const cut = cases.find((c) => c.name === "a rate limit ends the list")!;
    const limited: unknown = wrap(cut.files);
    assert.ok(isObservedSettings(limited));
    const rest = settingRows("exposedfiles", limited, t).at(-1)!;
    assert.equal(rest.label, t("exposedFiles.rest"));
    assert.ok(rest.value.startsWith("/.git-credentials, /.htpasswd"), rest.value);
    assert.ok(rest.value.includes("429"), rest.value);
  }
  assert.equal(evidenceNote("exposedfiles", 0), undefined);
});

test("every result of the check has a state, text and next step in both languages", () => {
  const details = [
    ["exposedFilesSecrets", "state.present"],
    ["exposedFilesRepository", "state.present"],
    ["exposedFilesServerInfo", "state.present"],
    ["exposedFilesFolderIndex", "state.present"],
    ["exposedFiles", "state.absent"],
    ["exposedFilesIncomplete", "state.unknown"],
    ["exposedFilesOff", "state.off"],
  ] as const;
  for (const [detail, state] of details) {
    const finding = {
      id: "exposedfiles",
      status: "warning",
      titleKey: "check.exposedfiles",
      detailKey: `detail.${detail}`,
      guidanceKey: `guidance.${detail}`,
    } as Finding;
    assert.equal(settingState(finding, wrap(null) as never), state, detail);
    for (const dictionary of [en, pl] as Record<string, string>[]) {
      for (const key of [`detail.${detail}`, `guidance.${detail}`, `observed.${detail}`]) {
        assert.ok(dictionary[key], key);
      }
    }
  }
});
