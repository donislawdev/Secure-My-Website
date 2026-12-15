import { fill } from "./i18n.ts";
import { isWebOrigin } from "./webOrigin.ts";
import en from "../../../resources/en.json" with { type: "json" };
import list from "../../../resources/exposed-files.json" with { type: "json" };

// Written from exposed_files.rs by a Rust test, so the window asks about nothing
// the engine does not.

/** The address asked first, which no site has, so its answer is the error page. */
export const MISSING_PAGE: string = list.missingPage;

/** The files asked for, in the order they are sent, with the text that says what a found file is. */
export const EXPOSED_FILES: readonly { path: string; found: string }[] = list.files;

/** The most requests one site or one folder gets: the missing page, then each file. */
export const EXPOSED_FILE_REQUESTS = EXPOSED_FILES.length + 1;

/** The most folders of one site asked in one scan. */
export const MAX_FOLDERS: number = list.maxFolders;

/** The most paths a user can add, and the longest one as an address writes it. */
export const MAX_OWN_PATHS: number = list.maxOwnPaths;
const MAX_OWN_PATH_BYTES: number = list.maxOwnPathBytes;

/** The text of each debug page and server, by the name the report writes. */
const DEBUG_PAGES: Readonly<Record<string, string>> = list.debugPages;
const SERVERS: Readonly<Record<string, string>> = list.servers;

export type PageResult =
  | { kind: "debug"; page: string }
  | { kind: "serverVersion"; server: string }
  | { kind: "other" }
  | { kind: "rateLimited" }
  | { kind: "failed"; key: string };

export interface MissingPage {
  status: number | null;
  result: PageResult;
}

export type FileResult =
  | { kind: "found" }
  | { kind: "notFound" }
  | { kind: "rateLimited" }
  | { kind: "failed"; key: string };

export interface FileAnswer {
  path: string;
  status: number | null;
  result: FileResult;
}

/** The first folder of the address, such as /app/ for /app/page. */
export type Folder =
  | { kind: "asked"; path: string; missingPage: MissingPage; answers: FileAnswer[] }
  | { kind: "overLimit"; path: string }
  | { kind: "stopped"; path: string };

/**
 * What the error page of the origin the audit ended on is and which files could be
 * downloaded, then the same in the first folder of the address.
 */
export interface ExposedFiles {
  origin: string;
  missingPage: MissingPage;
  /** The files of the list, then the paths in ownPaths. */
  answers: FileAnswer[];
  /** The paths the user added, asked at the origin only. */
  ownPaths?: string[];
  folder?: Folder;
}

/** The answers of one place: the origin, or a folder with its path without the last slash as base. */
interface ListOf {
  base: string;
  missingPage: MissingPage;
  answers: FileAnswer[];
  /** The paths the user added. Empty in a folder. */
  own: readonly string[];
}

/** Every path of a list in the order asked: the files, then the paths the user added. */
const listPaths = (own: readonly string[]) => [...EXPOSED_FILES.map((file) => file.path), ...own];

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function hasOnly(value: object, keys: readonly string[]) {
  return Object.keys(value).every((key) => keys.includes(key));
}

const isErrorKey = (key: unknown) =>
  typeof key === "string" && key.startsWith("error.") && Object.hasOwn(en, key);

function isPageResult(value: unknown): value is PageResult {
  if (!isObject(value)) return false;
  switch (value.kind) {
    case "debug":
      return (
        hasOnly(value, ["kind", "page"]) &&
        typeof value.page === "string" &&
        Object.hasOwn(DEBUG_PAGES, value.page)
      );
    case "serverVersion":
      return (
        hasOnly(value, ["kind", "server"]) &&
        typeof value.server === "string" &&
        Object.hasOwn(SERVERS, value.server)
      );
    case "other":
    case "rateLimited":
      return hasOnly(value, ["kind"]);
    case "failed":
      return hasOnly(value, ["kind", "key"]) && isErrorKey(value.key);
    default:
      return false;
  }
}

/** Mirrors MissingPage::valid in Rust. */
function isMissingPage(value: unknown): value is MissingPage {
  if (!isObject(value) || !hasOnly(value, ["status", "result"]) || !isPageResult(value.result)) {
    return false;
  }
  const status = value.status;
  if (value.result.kind === "failed") return status === null;
  if (typeof status !== "number" || !Number.isInteger(status)) return false;
  if (value.result.kind === "rateLimited") return status === 429;
  return status >= 100 && status <= 599 && status !== 429;
}

function isResult(value: unknown): value is FileResult {
  if (!isObject(value)) return false;
  switch (value.kind) {
    case "found":
    case "notFound":
    case "rateLimited":
      return hasOnly(value, ["kind"]);
    case "failed":
      return hasOnly(value, ["kind", "key"]) && isErrorKey(value.key);
    default:
      return false;
  }
}

const ends = (result: FileResult | PageResult) =>
  result.kind === "rateLimited" || result.kind === "failed";

function isAnswer(value: unknown, path: string): value is FileAnswer {
  if (
    !isObject(value) ||
    !hasOnly(value, ["path", "status", "result"]) ||
    value.path !== path ||
    !isResult(value.result)
  ) {
    return false;
  }
  const status = value.status;
  if (value.result.kind === "failed") return status === null;
  if (typeof status !== "number" || !Number.isInteger(status)) return false;
  switch (value.result.kind) {
    case "found":
      return status >= 200 && status <= 299;
    case "rateLimited":
      return status === 429;
    case "notFound":
      return status >= 100 && status <= 599 && status !== 429;
  }
}

/** The missing page, then the paths in list order, and nothing after a 429 or a failed request. Mirrors ListRef::valid in Rust. */
function isList(missingPage: unknown, answers: unknown, own: readonly string[] = []): boolean {
  if (!isMissingPage(missingPage) || !Array.isArray(answers)) return false;
  if (ends(missingPage.result)) return answers.length === 0;
  const paths = listPaths(own);
  if (
    answers.length === 0 ||
    answers.length > paths.length ||
    !answers.every((answer, index) => isAnswer(answer, paths[index]!))
  ) {
    return false;
  }
  const valid = answers as FileAnswer[];
  return (
    valid.slice(0, -1).every((answer) => !ends(answer.result)) &&
    (valid.length === paths.length || ends(valid.at(-1)!.result))
  );
}

/** `.` or `..`, also with the dots encoded as %2e. Mirrors dot_segment in Rust. */
const isDotSegment = (segment: string) =>
  [".", ".."].includes(segment.toLowerCase().replaceAll("%2e", "."));

/** The bytes of `text` with each % and two hex digits decoded. Mirrors decoded in Rust. */
function decoded(text: string): number[] {
  const bytes = [...new TextEncoder().encode(text)];
  const out: number[] = [];
  for (let index = 0; index < bytes.length; index++) {
    const pair = String.fromCharCode(bytes[index + 1] ?? 0, bytes[index + 2] ?? 0);
    if (bytes[index] === 0x25 && /^[0-9a-fA-F]{2}$/.test(pair)) {
      out.push(parseInt(pair, 16));
      index += 2;
    } else {
      out.push(bytes[index]!);
    }
  }
  return out;
}

/** A path whose GET makes the server write a heap dump. Mirrors harmful in Rust. */
function isHarmful(path: string) {
  const last =
    path
      .split("/")
      .filter((segment) => segment !== "")
      .at(-1) ?? "";
  const bytes = decoded(last);
  const end = bytes.indexOf(0x3b);
  const name = String.fromCharCode(...(end === -1 ? bytes : bytes.slice(0, end)));
  return name.toLowerCase() === "heapdump";
}

/** A path an address writes as it is. Mirrors as_written in Rust. */
function isWrittenPath(path: string) {
  if (!path.startsWith("/") || path.startsWith("//")) return false;
  try {
    const url = new URL(`https://path.invalid${path}`);
    return url.pathname === path && url.search === "" && url.hash === "";
  } catch {
    return false;
  }
}

/** The paths of a user as the parser writes them. Mirrors own::valid_list in Rust. */
function isOwnPaths(value: unknown): value is string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_OWN_PATHS) return false;
  const asked = new Set(["/", MISSING_PAGE, ...EXPOSED_FILES.map((file) => file.path)]);
  return value.every(
    (path, index) =>
      typeof path === "string" &&
      new TextEncoder().encode(path).length <= MAX_OWN_PATH_BYTES &&
      isWrittenPath(path) &&
      !path.split("/").some(isDotSegment) &&
      !asked.has(path) &&
      !isHarmful(path) &&
      !value.slice(0, index).includes(path),
  );
}

/** Whether a 429 or a failed request ended a valid list, also at its last file. Mirrors ListRef::ended in Rust. */
const ended = (missingPage: MissingPage, answers: readonly FileAnswer[]) =>
  ends((answers.at(-1) ?? missingPage).result);

/** The first folder of a path, such as /app/ for /app/page. Mirrors first_folder in Rust. */
function firstFolder(pathname: string) {
  const [first, ...rest] = pathname.split("/").slice(1);
  return first && rest.length > 0 ? `/${first}/` : undefined;
}

/** A folder of one segment, as a parsed address writes it. Mirrors valid_folder in Rust. */
function isFolderPath(path: unknown): path is string {
  if (typeof path !== "string") return false;
  let url: URL;
  try {
    url = new URL(`https://folder.invalid${path}`);
  } catch {
    return false;
  }
  return (
    url.pathname === path && url.search === "" && url.hash === "" && firstFolder(path) === path
  );
}

function isFolder(value: unknown, originEnded: boolean): value is Folder {
  if (!isObject(value) || !isFolderPath(value.path)) return false;
  switch (value.kind) {
    case "asked":
      return (
        hasOnly(value, ["kind", "path", "missingPage", "answers"]) &&
        !originEnded &&
        isList(value.missingPage, value.answers)
      );
    case "overLimit":
      return hasOnly(value, ["kind", "path"]) && !originEnded;
    // A folder asked before in the scan can stop it, so it may follow a complete list.
    case "stopped":
      return hasOnly(value, ["kind", "path"]);
    default:
      return false;
  }
}

/** Answers the audit can produce. Mirrors ExposedFiles::valid in Rust. */
export function isExposedFiles(value: unknown): value is ExposedFiles {
  if (
    !isObject(value) ||
    !hasOnly(value, ["origin", "missingPage", "answers", "ownPaths", "folder"]) ||
    typeof value.origin !== "string" ||
    !isWebOrigin(value.origin) ||
    (Object.hasOwn(value, "ownPaths") && !isOwnPaths(value.ownPaths)) ||
    !isList(value.missingPage, value.answers, (value.ownPaths as string[] | undefined) ?? [])
  ) {
    return false;
  }
  const originEnded = ended(value.missingPage as MissingPage, value.answers as FileAnswer[]);
  return !Object.hasOwn(value, "folder") || isFolder(value.folder, originEnded);
}

/** The list of the origin, then the list of the folder when it was asked. */
function lists(files: ExposedFiles): ListOf[] {
  const folder = files.folder;
  return [
    {
      base: "",
      missingPage: files.missingPage,
      answers: files.answers,
      own: files.ownPaths ?? [],
    },
    ...(folder?.kind === "asked"
      ? [
          {
            base: folder.path.slice(0, -1),
            missingPage: folder.missingPage,
            answers: folder.answers,
            own: [],
          },
        ]
      : []),
  ];
}

/** A 2xx answer that is not the file, such as a page shown for every address, answered. */
const answered = (answer: FileAnswer) =>
  answer.status !== null && answer.status >= 200 && answer.status <= 299;

interface Row {
  key: string;
  label: string;
  value: string;
}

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
        t(
          status !== null && status >= 200 && status <= 299
            ? "exposedFiles.missingPageAnswered"
            : "exposedFiles.missingPageOther",
        ),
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
function listRows(list: ListOf, t: (key: string) => string): Row[] {
  const { base, answers, own } = list;
  // The rows of the folder need keys of their own.
  const keyOf = (key: string) => (base ? `${key}@${base}` : key);
  const rows: Row[] = [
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
  let ending: Row | undefined;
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
        const key = answered(answer) ? "exposedFiles.answered" : "exposedFiles.notFound";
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
 * The origin and the rows of its list, then the folder and the rows of its list.
 * Mirrors display_rows in Rust.
 */
export function exposedFileRows(files: ExposedFiles, t: (key: string) => string) {
  const [root, folderList] = lists(files);
  const rows: Row[] = [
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
  return rows;
}

/** Paths read from a file the user chose, with the name of the file, never its folder. */
export interface OwnPathsChoice {
  fileName: string;
  paths: string[];
}

/** Why a file of paths cannot be used. Mirrors OwnPathsError in Rust. */
export interface OwnPathsError {
  key: string;
  line?: number;
  first?: number;
}

const MAX_FILE_NAME_LENGTH = 1024;

export function isOwnPathsChoice(value: unknown): value is OwnPathsChoice {
  return (
    isObject(value) &&
    hasOnly(value, ["fileName", "paths"]) &&
    typeof value.fileName === "string" &&
    value.fileName.length <= MAX_FILE_NAME_LENGTH &&
    isOwnPaths(value.paths)
  );
}

const isLine = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;

/** A known error from the backend, or the fallback when the answer is not one. */
export function ownPathsError(value: unknown, fallback: string): OwnPathsError {
  const raw = isObject(value) ? value : { key: value };
  if (!isErrorKey(raw.key)) return { key: fallback };
  const error: OwnPathsError = { key: raw.key as string };
  if (isLine(raw.line)) error.line = raw.line;
  if (isLine(raw.first)) error.first = raw.first;
  return error;
}

/** The message with the line and the limits filled in. Mirrors OwnPathsError::message in Rust. */
export function ownPathsErrorText(error: OwnPathsError, t: (key: string) => string): string {
  return fill(t(error.key), {
    max: MAX_OWN_PATHS,
    bytes: MAX_OWN_PATH_BYTES,
    ...(error.line === undefined ? {} : { line: error.line }),
    ...(error.first === undefined ? {} : { first: error.first }),
  });
}
