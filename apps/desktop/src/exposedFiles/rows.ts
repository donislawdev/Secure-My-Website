import type { FactRow } from "../factRow.ts";
import { fill } from "../i18n.ts";
import { lists, type ExposedFiles, type Folder, type ListOf } from "./answers.ts";
import {
  DEBUG_PAGES,
  EXPOSED_FILES,
  listPaths,
  MAX_FOLDERS,
  MISSING_PAGE,
  SERVERS,
} from "./list.ts";
import { PAGE_PROBES, type PagePaths, type PageProbe } from "./pagePaths.ts";
import { isSuccess } from "./results.ts";

/** What the missing page showed. Mirrors missing_page_text in Rust. */
function missingPageText({ base, missingPage }: ListOf, t: (key: string) => string) {
  const { status, result } = missingPage;
  const values = { path: `${base}${MISSING_PAGE}`, status: status ?? "" };
  switch (result.kind) {
    case "debug":
      return fill(t("exposedFiles.missingPageDebug"), {
        ...values,
        what: t(DEBUG_PAGES[result.page]!),
      });
    case "serverVersion":
      return fill(t("exposedFiles.missingPageVersion"), {
        ...values,
        server: t(SERVERS[result.server]!),
      });
    case "other":
      return fill(
        t(isSuccess(status) ? "exposedFiles.missingPageAnswered" : "exposedFiles.missingPageOther"),
        values,
      );
    case "rateLimited":
      return fill(t("exposedFiles.rateLimited"), values);
    case "failed":
      return fill(t("exposedFiles.failed"), { reason: t(result.key) });
  }
}

/**
 * What the missing page showed, a row for each file found, a row for the other
 * files of each answer, the answer that ended the list, then a row for the files
 * not asked. Mirrors ListRef::push_rows in Rust.
 */
function listRows(list: ListOf, t: (key: string) => string): FactRow[] {
  const { base, answers, own } = list;
  // The rows of the folder need keys of their own.
  const keyOf = (key: string) => (base ? `${key}@${base}` : key);
  const rows: FactRow[] = [
    {
      key: keyOf("exposedFiles.missingPage"),
      label: t("exposedFiles.missingPage"),
      value: missingPageText(list, t),
    },
  ];
  if (own.length > 0) {
    rows.push({
      key: "exposedFiles.own",
      label: t("exposedFiles.own"),
      value: fill(t("exposedFiles.ownAsked"), { count: own.length }),
    });
  }
  const groups = new Map<string, string[]>();
  let ending: FactRow | undefined;
  answers.forEach((answer, index) => {
    // A path the user added has no text of what it is.
    const found = EXPOSED_FILES[index]?.found;
    const path = `${base}${answer.path}`;
    const status = answer.status ?? "";
    const result = answer.result;
    switch (result.kind) {
      case "found":
        rows.push({
          key: `exposedFiles.path:${path}`,
          label: path,
          value:
            found === undefined
              ? fill(t("exposedFiles.ownFound"), { status })
              : fill(t("exposedFiles.found"), { what: t(found), status }),
        });
        break;
      case "notFound": {
        // A 2xx answer that is not the file, such as a page shown for every address, answered.
        const key = isSuccess(answer.status) ? "exposedFiles.answered" : "exposedFiles.notFound";
        const label = fill(t(key), { status });
        groups.set(label, [...(groups.get(label) ?? []), path]);
        break;
      }
      case "rateLimited":
        ending = {
          key: `exposedFiles.path:${path}`,
          label: path,
          value: fill(t("exposedFiles.rateLimited"), { status }),
        };
        break;
      case "failed":
        ending = {
          key: `exposedFiles.path:${path}`,
          label: path,
          value: fill(t("exposedFiles.failed"), { reason: t(result.key) }),
        };
        break;
    }
  });
  for (const [label, paths] of groups) {
    rows.push({ key: keyOf(`exposedFiles.group:${label}`), label, value: paths.join(", ") });
  }
  if (ending) rows.push(ending);
  const all = listPaths(own);
  if (answers.length < all.length) {
    const paths = all.slice(answers.length).map((path) => `${base}${path}`);
    const last = (answers.at(-1) ?? list.missingPage).result;
    const reason =
      last.kind === "rateLimited" ? "exposedFiles.restRateLimited" : "exposedFiles.restFailed";
    rows.push({
      key: keyOf("exposedFiles.rest"),
      label: t("exposedFiles.rest"),
      value: fill(t(reason), { paths: paths.join(", ") }),
    });
  }
  return rows;
}

/** The text of the folder row. */
function folderText(folder: Folder, t: (key: string) => string) {
  switch (folder.kind) {
    case "asked":
      return fill(t("exposedFiles.folderAsked"), { path: folder.path });
    case "overLimit":
      return fill(t("exposedFiles.folderOverLimit"), { path: folder.path, count: MAX_FOLDERS });
    case "stopped":
      return fill(t("exposedFiles.folderStopped"), { path: folder.path });
  }
}

/**
 * How many paths of this kind the page has, a row for each path where what was
 * looked for was found, a row for the other paths of each answer, the answers
 * that ended the requests, the paths not asked and whether there are more.
 * Mirrors PagePaths::push_rows in Rust.
 */
function pagePathRows(probe: PageProbe, paths: PagePaths, t: (key: string) => string): FactRow[] {
  const { texts } = probe;
  const head = { key: texts.label, label: t(texts.label) };
  if (paths.kind === "pageNotRead") {
    return [{ ...head, value: t(texts.notRead) }];
  }
  const { more } = paths;
  const rows: FactRow[] = [
    {
      ...head,
      value:
        paths.paths.length === 0 && !more
          ? t(texts.none)
          : fill(t(texts.asked), { count: paths.paths.length }),
    },
  ];
  const groups = new Map<string, string[]>();
  const endings: FactRow[] = [];
  const stopped: string[] = [];
  for (const answer of paths.paths) {
    const { path, result } = answer;
    const status = answer.status ?? "";
    const key = `${probe.field}:${path}`;
    switch (result.kind) {
      case "found":
        rows.push({ key, label: path, value: fill(t(texts.found), { status }) });
        break;
      case "notFound": {
        const label = fill(t(texts.notFound), { status });
        groups.set(label, [...(groups.get(label) ?? []), path]);
        break;
      }
      case "rateLimited":
        endings.push({ key, label: path, value: fill(t("exposedFiles.rateLimited"), { status }) });
        break;
      case "failed":
        endings.push({
          key,
          label: path,
          value: fill(t("exposedFiles.failed"), { reason: t(result.key) }),
        });
        break;
      case "stopped":
        stopped.push(path);
        break;
    }
  }
  for (const [label, grouped] of groups) {
    rows.push({ key: `${probe.field}.group:${label}`, label, value: grouped.join(", ") });
  }
  rows.push(...endings);
  if (stopped.length > 0) {
    rows.push({
      key: texts.stopped,
      label: t(texts.stopped),
      value: fill(t("exposedFiles.pathsStoppedText"), { paths: stopped.join(", ") }),
    });
  }
  if (more) {
    rows.push({
      key: texts.more,
      label: t(texts.more),
      value: fill(t(texts.moreText), { count: probe.max }),
    });
  }
  return rows;
}

/**
 * The origin and the rows of its list, then the folder and the rows of its list,
 * then the folders the page loads files from and the maps of its scripts. Mirrors
 * display_rows in Rust.
 */
export function exposedFileRows(files: ExposedFiles, t: (key: string) => string) {
  const [root, folderList] = lists(files);
  const rows: FactRow[] = [
    { key: "exposedFiles.origin", label: t("exposedFiles.origin"), value: files.origin },
    ...listRows(root!, t),
  ];
  if (files.folder) {
    rows.push({
      key: "exposedFiles.folder",
      label: t("exposedFiles.folder"),
      value: folderText(files.folder, t),
    });
  }
  if (folderList) rows.push(...listRows(folderList, t));
  for (const probe of PAGE_PROBES) rows.push(...pagePathRows(probe, files[probe.field], t));
  return rows;
}
