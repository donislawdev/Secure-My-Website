import { hasOnly, isErrorWithText, isRecord, isWrittenPath } from "../savedValues.ts";
import { isWebOrigin } from "../webOrigin.ts";
import { DEBUG_PAGES, listPaths, SERVERS } from "./list.ts";
import { isOwnPaths } from "./ownPaths.ts";
import { isPagePaths, PAGE_PROBES, type PagePaths } from "./pagePaths.ts";
import {
  fitsStatus,
  isFileResult,
  isOtherStatus,
  type FileAnswer,
  type FileResult,
} from "./results.ts";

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

/** The first folder of the address, such as /app/ for /app/page. */
export type Folder =
  | { kind: "asked"; path: string; missingPage: MissingPage; answers: FileAnswer[] }
  | { kind: "overLimit"; path: string }
  | { kind: "stopped"; path: string };

/**
 * What the error page of the origin the audit ended on is and which files could be
 * downloaded, then the same in the first folder of the address, then whether the
 * folders the page loads files from list them and whether the source maps of its
 * scripts can be downloaded.
 */
export interface ExposedFiles {
  origin: string;
  missingPage: MissingPage;
  /** The files of the list, then the paths in ownPaths. */
  answers: FileAnswer[];
  /** The paths the user added, asked at the origin only. */
  ownPaths?: string[];
  folder?: Folder;
  listings: PagePaths;
  sourceMaps: PagePaths;
}

/** The answers of one place: the origin, or a folder with its path without the last slash as base. */
export interface ListOf {
  base: string;
  missingPage: MissingPage;
  answers: FileAnswer[];
  /** The paths the user added. Empty in a folder. */
  own: readonly string[];
}

function isPageResult(value: unknown): value is PageResult {
  if (!isRecord(value)) return false;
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
      return hasOnly(value, ["kind", "key"]) && isErrorWithText(value.key);
    default:
      return false;
  }
}

/** Mirrors MissingPage::valid in Rust. */
function isMissingPage(value: unknown): value is MissingPage {
  if (!isRecord(value) || !hasOnly(value, ["status", "result"]) || !isPageResult(value.result)) {
    return false;
  }
  const status = value.status;
  if (value.result.kind === "failed") return status === null;
  if (value.result.kind === "rateLimited") return status === 429;
  return isOtherStatus(status);
}

const ends = (result: FileResult | PageResult) =>
  result.kind === "rateLimited" || result.kind === "failed";

const isAnswer = (value: unknown, path: string): value is FileAnswer =>
  isRecord(value) &&
  hasOnly(value, ["path", "status", "result"]) &&
  value.path === path &&
  isFileResult(value.result) &&
  fitsStatus(value.result.kind, value.status);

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

/** Whether a 429 or a failed request ended a valid list, also at its last file. Mirrors ListRef::ended in Rust. */
const ended = (missingPage: MissingPage, answers: readonly FileAnswer[]) =>
  ends((answers.at(-1) ?? missingPage).result);

/** The first folder of a path, such as /app/ for /app/page. Mirrors first_folder in Rust. */
function firstFolder(pathname: string) {
  const [first, ...rest] = pathname.split("/").slice(1);
  return first && rest.length > 0 ? `/${first}/` : undefined;
}

/** A folder of one segment, as a parsed address writes it. Mirrors valid_folder in Rust. */
const isFolderPath = (path: unknown): path is string =>
  typeof path === "string" && isWrittenPath(path) && firstFolder(path) === path;

function isFolder(value: unknown, originEnded: boolean): value is Folder {
  if (!isRecord(value) || !isFolderPath(value.path)) return false;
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
    !isRecord(value) ||
    !hasOnly(value, [
      "origin",
      "missingPage",
      "answers",
      "ownPaths",
      "folder",
      "listings",
      "sourceMaps",
    ]) ||
    typeof value.origin !== "string" ||
    !isWebOrigin(value.origin) ||
    !PAGE_PROBES.every((probe) => isPagePaths(probe, value[probe.field])) ||
    (Object.hasOwn(value, "ownPaths") && !isOwnPaths(value.ownPaths)) ||
    !isList(value.missingPage, value.answers, (value.ownPaths as string[] | undefined) ?? [])
  ) {
    return false;
  }
  const originEnded = ended(value.missingPage as MissingPage, value.answers as FileAnswer[]);
  // The origin is asked first for each address, so once its list ended no path
  // taken from a page was asked, now or for an earlier address.
  const askedAfterEnd = (paths: PagePaths) =>
    paths.kind === "asked" && paths.paths.some((answer) => answer.result.kind !== "stopped");
  if (originEnded && PAGE_PROBES.some((probe) => askedAfterEnd(value[probe.field] as PagePaths))) {
    return false;
  }
  return !Object.hasOwn(value, "folder") || isFolder(value.folder, originEnded);
}

/** The list of the origin, then the list of the folder when it was asked. */
export function lists(files: ExposedFiles): ListOf[] {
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
