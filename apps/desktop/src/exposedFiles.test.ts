import assert from "node:assert/strict";
import { test } from "node:test";
import { evidenceNote } from "./checks.ts";
import { isObservedSettings, settingRows, settingState } from "./observedSettings.ts";
import {
  EXPOSED_FILE_REQUESTS,
  EXPOSED_FILES,
  MAX_FOLDERS,
  MAX_LISTING_FOLDERS,
  MAX_SOURCE_MAPS,
  MISSING_PAGE,
} from "./exposedFiles/list.ts";
import { checkIds } from "./checks.ts";
import { type Finding } from "./model.ts";
import { fill } from "./i18n.ts";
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
 * answer of each file of the list, at the origin and in the folder, and
 * "ownAnswers" follow them. Without "listings" or "sourceMaps" the page was not
 * read, and "omitted" leaves the field out. Mirrors expand in the Rust test. */
function expand(files: unknown): unknown {
  const list = expandList(withPagePaths(withPagePaths(files, "listings"), "sourceMaps"));
  if (typeof list !== "object" || list === null || !("folder" in list)) return list;
  return { ...list, folder: expandList(list.folder) };
}

function withPagePaths(files: unknown, field: string): unknown {
  if (typeof files !== "object" || files === null) return files;
  const fields = files as Record<string, unknown>;
  if (!(field in fields)) return { ...fields, [field]: { kind: "pageNotRead" } };
  if (fields[field] !== "omitted") return files;
  const { [field]: _omitted, ...rest } = fields;
  return rest;
}

function expandList(files: unknown): unknown {
  if (typeof files !== "object" || files === null) return files;
  const { ownAnswers, ...list } = files as { ownAnswers?: object[] };
  const expanded = "every" in list ? expandEvery(list) : list;
  if (ownAnswers === undefined) return expanded;
  const { answers = [], ...rest } = expanded as { answers?: object[] };
  return { ...rest, answers: [...answers, ...ownAnswers] };
}

function expandEvery(files: object): object {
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
  assert.ok(MISSING_PAGE.startsWith("/") && !paths.includes(MISSING_PAGE));
  assert.equal(EXPOSED_FILE_REQUESTS, paths.length + 1);
  assert.equal(MAX_FOLDERS, 3);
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
    const page = (key: string, code: number, values: Record<string, string> = {}) =>
      fill(t(key), { path: MISSING_PAGE, status: code, ...values });

    const rows = settingRows("exposedfiles", settingsOf("two files found"), t);
    const others = EXPOSED_FILES.map((f) => f.path).filter(
      (path) => path !== "/.git/HEAD" && path !== "/.DS_Store",
    );
    assert.deepEqual(
      rows.map((r) => [r.label, r.label.startsWith("/") ? "" : r.value]),
      [
        [t("exposedFiles.origin"), "https://shop.test"],
        [t("exposedFiles.missingPage"), page("exposedFiles.missingPageOther", 404)],
        ["/.git/HEAD", ""],
        ["/.DS_Store", ""],
        [status("exposedFiles.notFound", 404), others.join(", ")],
        [t("exposedFiles.listings"), t("exposedFiles.listingsNotRead")],
        [t("exposedFiles.sourceMaps"), t("exposedFiles.sourceMapsNotRead")],
      ],
    );
    assert.ok(rows[2]!.value.includes(t("exposedFiles.foundGitHead")), rows[2]!.value);
    assert.ok(rows[3]!.value.includes("206"), rows[3]!.value);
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
        t("exposedFiles.missingPage"),
        status("exposedFiles.notFound", 404),
        "/.git/config",
        t("exposedFiles.rest"),
        t("exposedFiles.listings"),
        t("exposedFiles.sourceMaps"),
      ],
    );
    assert.equal(cut[2]!.value, "/.env, /.git/HEAD");
    assert.ok(
      cut.at(-3)!.value.startsWith("/wp-config.php.bak, /wp-config.php~"),
      cut.at(-3)!.value,
    );
    assert.ok(cut.at(-3)!.value.includes("429"), cut.at(-3)!.value);

    // What the page that does not exist showed, and a list it ended.
    const pageRow = (name: string) =>
      settingRows("exposedfiles", settingsOf(name), t).find(
        (r) => r.key === "exposedFiles.missingPage",
      )!.value;
    assert.equal(
      pageRow("a debug page at the missing page"),
      page("exposedFiles.missingPageDebug", 404, { what: t("exposedFiles.debugDjango") }),
    );
    assert.equal(
      pageRow("a server version on the error page"),
      page("exposedFiles.missingPageVersion", 404, { server: t("exposedFiles.serverNginx") }),
    );
    assert.equal(
      pageRow("a page that does not exist answered like a page"),
      page("exposedFiles.missingPageAnswered", 200),
    );
    const stopped = settingRows(
      "exposedfiles",
      settingsOf("a rate limit on the missing page ends the list"),
      t,
    );
    assert.deepEqual(
      stopped.map((r) => r.label),
      [
        t("exposedFiles.origin"),
        t("exposedFiles.missingPage"),
        t("exposedFiles.rest"),
        t("exposedFiles.listings"),
        t("exposedFiles.sourceMaps"),
      ],
    );
    assert.equal(stopped[1]!.value, status("exposedFiles.rateLimited", 429));
    assert.ok(stopped[2]!.value.startsWith("/.env, /.git/HEAD"), stopped[2]!.value);
    assert.ok(stopped[2]!.value.includes("429"), stopped[2]!.value);
    for (const r of [...rows, ...more, ...cut, ...stopped])
      assert.ok(!r.value.includes("{"), r.value);
  }
  assert.equal(evidenceNote("exposedfiles", 0), undefined);
});

test("the rows of the folder follow the rows of the origin with the folder in each path", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    const rows = settingRows("exposedfiles", settingsOf("a file found in the folder"), t);
    const notFound = t("exposedFiles.notFound").replace("{status}", "404");
    assert.deepEqual(
      rows.map((r) => r.label),
      [
        t("exposedFiles.origin"),
        t("exposedFiles.missingPage"),
        notFound,
        t("exposedFiles.folder"),
        t("exposedFiles.missingPage"),
        "/app/.git/HEAD",
        notFound,
        t("exposedFiles.listings"),
        t("exposedFiles.sourceMaps"),
      ],
    );
    assert.equal(rows[3]!.value, fill(t("exposedFiles.folderAsked"), { path: "/app/" }));
    assert.ok(rows[4]!.value.includes(`/app${MISSING_PAGE}`), rows[4]!.value);
    assert.ok(rows[6]!.value.startsWith("/app/.env, /app/.git/config"), rows[6]!.value);
    assert.equal(new Set(rows.map((r) => r.key)).size, rows.length);

    const debug = settingRows("exposedfiles", settingsOf("a debug page in the folder"), t);
    assert.ok(debug[4]!.value.includes(t("exposedFiles.debugSymfony")), debug[4]!.value);

    const cut = settingRows(
      "exposedfiles",
      settingsOf("a folder whose list a rate limit ended"),
      t,
    );
    assert.deepEqual(
      cut.slice(3).map((r) => r.label),
      [
        t("exposedFiles.folder"),
        t("exposedFiles.missingPage"),
        t("exposedFiles.rest"),
        t("exposedFiles.listings"),
        t("exposedFiles.sourceMaps"),
      ],
    );
    assert.ok(cut.at(-3)!.value.startsWith("/app/.env, /app/.git/HEAD"), cut.at(-3)!.value);

    const over = settingRows("exposedfiles", settingsOf("a folder over the limit"), t);
    assert.equal(over.length, 6);
    assert.equal(
      over[3]!.value,
      fill(t("exposedFiles.folderOverLimit"), { path: "/shop/", count: MAX_FOLDERS }),
    );
    const ended = settingRows(
      "exposedfiles",
      settingsOf("a folder not asked after a rate limit"),
      t,
    );
    assert.equal(ended.at(-3)!.value, fill(t("exposedFiles.folderStopped"), { path: "/app/" }));
    for (const r of [...rows, ...debug, ...cut, ...over, ...ended])
      assert.ok(!r.value.includes("{"), r.value);
  }
});

test("the folders the page loads files from follow the folder, with a row for each listing", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    const tail = (name: string) => {
      const rows = settingRows("exposedfiles", settingsOf(name), t);
      assert.equal(new Set(rows.map((r) => r.key)).size, rows.length, name);
      for (const r of rows) assert.ok(!r.value.includes("{"), r.value);
      return rows.slice(
        rows.findIndex((r) => r.key === "exposedFiles.listings"),
        rows.findIndex((r) => r.key === "exposedFiles.sourceMaps"),
      );
    };
    const pairs = (name: string) => tail(name).map((r) => [r.label, r.value]);
    const head = (value: string) => [t("exposedFiles.listings"), value];
    const asked = (count: number) => head(fill(t("exposedFiles.listingsAsked"), { count }));
    const more = [
      t("exposedFiles.listingsMore"),
      fill(t("exposedFiles.listingsMoreText"), { count: MAX_LISTING_FOLDERS }),
    ];
    assert.deepEqual(pairs("folders of the page's files asked"), [
      asked(3),
      ["/uploads/2026/12/", fill(t("exposedFiles.listingFound"), { status: 200 })],
      [fill(t("exposedFiles.listingNot"), { status: 403 }), "/assets/js/"],
      [fill(t("exposedFiles.listingNot"), { status: 404 }), "/assets/css/"],
      more,
    ]);
    assert.deepEqual(pairs("a page that was not read"), [head(t("exposedFiles.listingsNotRead"))]);
    assert.deepEqual(pairs("a page that loads no files from folders of its site"), [
      head(t("exposedFiles.listingsNone")),
    ]);
    assert.deepEqual(pairs("folders left out only"), [asked(0), more]);
    assert.deepEqual(pairs("a rate limit ends the folders"), [
      asked(2),
      ["/a/", fill(t("exposedFiles.rateLimited"), { status: 429 })],
      [
        t("exposedFiles.listingsStopped"),
        fill(t("exposedFiles.pathsStoppedText"), { paths: "/b/" }),
      ],
    ]);
    assert.deepEqual(pairs("a folder not asked before one asked for an earlier address"), [
      asked(2),
      [fill(t("exposedFiles.listingNot"), { status: 404 }), "/assets/js/"],
      [
        t("exposedFiles.listingsStopped"),
        fill(t("exposedFiles.pathsStoppedText"), { paths: "/new/" }),
      ],
    ]);
    assert.deepEqual(pairs("a folder whose request failed"), [
      asked(1),
      ["/a/", fill(t("exposedFiles.failed"), { reason: t("error.timeout") })],
    ]);
  }
  assert.equal(MAX_LISTING_FOLDERS, 5);
});

test("the source maps of the page's scripts follow its folders, with a row for each map found", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    const pairs = (name: string) => {
      const rows = settingRows("exposedfiles", settingsOf(name), t);
      assert.equal(new Set(rows.map((r) => r.key)).size, rows.length, name);
      for (const r of rows) assert.ok(!r.value.includes("{"), r.value);
      const start = rows.findIndex((r) => r.key === "exposedFiles.sourceMaps");
      assert.ok(start > rows.findIndex((r) => r.key === "exposedFiles.listings"), name);
      return rows.slice(start).map((r) => [r.label, r.value]);
    };
    const head = (value: string) => [t("exposedFiles.sourceMaps"), value];
    const asked = (count: number) => head(fill(t("exposedFiles.sourceMapsAsked"), { count }));
    const more = [
      t("exposedFiles.sourceMapsMore"),
      fill(t("exposedFiles.sourceMapsMoreText"), { count: MAX_SOURCE_MAPS }),
    ];
    assert.deepEqual(pairs("source maps of the page's scripts asked"), [
      asked(3),
      ["/assets/index-4f2a.js.map", fill(t("exposedFiles.sourceMapFound"), { status: 200 })],
      [fill(t("exposedFiles.sourceMapNot"), { status: 404 }), "/assets/vendor.mjs.map"],
      [fill(t("exposedFiles.sourceMapNot"), { status: 200 }), "/lib/old.CJS.map"],
      more,
    ]);
    assert.deepEqual(pairs("a page that was not read"), [
      head(t("exposedFiles.sourceMapsNotRead")),
    ]);
    assert.deepEqual(pairs("a page that loads no scripts from its site"), [
      head(t("exposedFiles.sourceMapsNone")),
    ]);
    assert.deepEqual(pairs("scripts left out only"), [asked(0), more]);
    assert.deepEqual(pairs("source maps not asked after a folder rate limited"), [
      asked(1),
      [
        t("exposedFiles.sourceMapsStopped"),
        fill(t("exposedFiles.pathsStoppedText"), { paths: "/a.js.map" }),
      ],
    ]);
  }
  assert.equal(MAX_SOURCE_MAPS, 5);
});

test("the paths of the user follow the list, with a row of their own", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    const rows = settingRows("exposedfiles", settingsOf("a path of the user found"), t);
    assert.deepEqual(
      rows.slice(0, 4).map((r) => r.label),
      [
        t("exposedFiles.origin"),
        t("exposedFiles.missingPage"),
        t("exposedFiles.own"),
        "/backup-2024.zip",
      ],
    );
    assert.equal(rows[2]!.value, fill(t("exposedFiles.ownAsked"), { count: 2 }));
    assert.equal(rows[3]!.value, fill(t("exposedFiles.ownFound"), { status: 200 }));
    assert.ok(rows.at(-3)!.value.endsWith(", /old%20site/"), rows.at(-3)!.value);

    // A list a rate limit ended before the paths names them as not checked.
    const cut = settingRows(
      "exposedfiles",
      settingsOf("a rate limit in the list before the paths of the user"),
      t,
    );
    const rest = cut.find((r) => r.label === t("exposedFiles.rest"))!;
    assert.ok(
      rest.value.includes(`${EXPOSED_FILES.at(-1)!.path}, /backup-2024.zip, /old%20site/`),
      rest.value,
    );
    assert.equal(new Set(cut.map((r) => r.key)).size, cut.length);
  }
});

test("every result of the check has a state, text and next step in both languages", () => {
  const details = [
    ["exposedFilesSecrets", "state.present"],
    ["exposedFilesData", "state.present"],
    ["exposedFilesRepository", "state.present"],
    ["exposedFilesDebug", "state.present"],
    ["exposedFilesLog", "state.present"],
    ["exposedFilesServerInfo", "state.present"],
    ["exposedFilesListing", "state.present"],
    ["exposedFilesSourceMap", "state.present"],
    ["exposedFilesApiDocs", "state.present"],
    ["exposedFilesFolderIndex", "state.present"],
    ["exposedFilesServerVersion", "state.present"],
    ["exposedFilesOwn", "state.present"],
    ["exposedFiles", "state.absent"],
    ["exposedFilesWithOwn", "state.absent"],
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
