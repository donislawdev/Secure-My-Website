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

/** A fixture case as the program writes it: "every" and "except" stand for the
 * answer of each file of the list. Mirrors expand in the Rust test. */
function expand(files: unknown): unknown {
  if (typeof files !== "object" || files === null || !("every" in files)) return files;
  const {
    every,
    except = [],
    ...rest
  } = files as {
    every: object;
    except?: { path: string }[];
  };
  for (const answer of except) {
    assert.ok(
      EXPOSED_FILES.some((f) => f.path === answer.path),
      answer.path,
    );
  }
  return {
    ...rest,
    answers: EXPOSED_FILES.map(
      ({ path }) => except.find((answer) => answer.path === path) ?? { path, ...every },
    ),
  };
}

const settingsOf = (name: string) => {
  const settings: unknown = wrap(expand(cases.find((c) => c.name === name)!.files));
  assert.ok(isObservedSettings(settings), name);
  return settings;
};

test("the desktop reads back exactly the exposed-file answers the Rust import accepts", () => {
  assert.ok(cases.filter((c) => !c.valid).length > 15);
  for (const c of cases) assert.equal(isObservedSettings(wrap(expand(c.files))), c.valid, c.name);
});

test("the list of files is the one the engine sends, and the check is the last one", () => {
  // The list comes from FILES in Rust. These are spot checks that it is the list.
  const paths = EXPOSED_FILES.map((f) => f.path);
  assert.deepEqual(paths.slice(0, 3), ["/.env", "/.git/HEAD", "/.git/config"]);
  assert.equal(paths.at(-1), "/.DS_Store");
  assert.equal(new Set(paths).size, paths.length);
  assert.ok(!paths.includes("/actuator/heapdump"));
  for (const { found } of EXPOSED_FILES) {
    assert.ok(Object.hasOwn(en, found) && Object.hasOwn(pl, found), found);
  }
  assert.equal(checkIds.at(-1), "exposedfiles");
});

test("exposed-file rows show files found one by one and the rest by answer in both languages", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    const status = (key: string, code: number) => t(key).replace("{status}", String(code));

    const rows = settingRows("exposedfiles", settingsOf("two files found"), t);
    const others = EXPOSED_FILES.map((f) => f.path).filter(
      (path) => path !== "/.git/HEAD" && path !== "/.DS_Store",
    );
    assert.deepEqual(
      rows.map((r) => [r.label, r.value.startsWith("/") ? r.value : ""]),
      [
        [t("exposedFiles.origin"), ""],
        ["/.git/HEAD", ""],
        ["/.DS_Store", ""],
        [status("exposedFiles.notFound", 404), others.join(", ")],
      ],
    );
    assert.equal(rows[0]!.value, "https://shop.test");
    assert.ok(rows[1]!.value.includes(t("exposedFiles.foundGitHead")), rows[1]!.value);
    assert.ok(rows[2]!.value.includes("206"), rows[2]!.value);
    assert.equal(new Set(rows.map((r) => r.key)).size, rows.length);
    assert.equal(evidenceNote("exposedfiles", rows.length), "exposedFiles.scope");

    const more = settingRows("exposedfiles", settingsOf("new files found"), t);
    const value = (label: string) => more.find((r) => r.label === label)!.value;
    assert.ok(value("/actuator").includes(t("exposedFiles.foundActuator")), value("/actuator"));
    assert.ok(
      value("/storage/logs/laravel.log").includes(t("exposedFiles.foundLaravelLog")),
      value("/storage/logs/laravel.log"),
    );
    // A 2xx answer that is not the file answered, so it is not "not downloadable".
    assert.equal(value(status("exposedFiles.answered", 200)), "/.npmrc");

    const cut = settingRows("exposedfiles", settingsOf("a rate limit ends the list"), t);
    assert.deepEqual(
      cut.map((r) => r.label),
      [
        t("exposedFiles.origin"),
        status("exposedFiles.notFound", 404),
        "/.git/config",
        t("exposedFiles.rest"),
      ],
    );
    assert.equal(cut[1]!.value, "/.env, /.git/HEAD");
    assert.ok(
      cut.at(-1)!.value.startsWith("/wp-config.php.bak, /wp-config.php~"),
      cut.at(-1)!.value,
    );
    assert.ok(cut.at(-1)!.value.includes("429"), cut.at(-1)!.value);
    for (const r of [...rows, ...more, ...cut]) assert.ok(!r.value.includes("{"), r.value);
  }
  assert.equal(evidenceNote("exposedfiles", 0), undefined);
});

test("every result of the check has a state, text and next step in both languages", () => {
  const details = [
    ["exposedFilesSecrets", "state.present"],
    ["exposedFilesRepository", "state.present"],
    ["exposedFilesLog", "state.present"],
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
