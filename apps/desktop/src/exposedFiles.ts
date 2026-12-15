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

/** The most requests one site gets: the missing page, then each file. */
export const EXPOSED_FILE_REQUESTS = EXPOSED_FILES.length + 1;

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

/** What the error page of the origin the audit ended on is, and which files could be downloaded. */
export interface ExposedFiles {
  origin: string;
  missingPage: MissingPage;
  answers: FileAnswer[];
}

function hasOnly(value: object, keys: readonly string[]) {
  return Object.keys(value).every((key) => keys.includes(key));
}

const isErrorKey = (key: unknown) =>
  typeof key === "string" && key.startsWith("error.") && Object.hasOwn(en, key);

function isPageResult(value: unknown): value is PageResult {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  switch (r.kind) {
    case "debug":
      return (
        hasOnly(r, ["kind", "page"]) &&
        typeof r.page === "string" &&
        Object.hasOwn(DEBUG_PAGES, r.page)
      );
    case "serverVersion":
      return (
        hasOnly(r, ["kind", "server"]) &&
        typeof r.server === "string" &&
        Object.hasOwn(SERVERS, r.server)
      );
    case "other":
    case "rateLimited":
      return hasOnly(r, ["kind"]);
    case "failed":
      return hasOnly(r, ["kind", "key"]) && isErrorKey(r.key);
    default:
      return false;
  }
}

/** Mirrors MissingPage::valid in Rust. */
function isMissingPage(value: unknown): value is MissingPage {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const p = value as Record<string, unknown>;
  if (!hasOnly(p, ["status", "result"]) || !isPageResult(p.result)) return false;
  const status = p.status;
  if (p.result.kind === "failed") return status === null;
  if (typeof status !== "number" || !Number.isInteger(status)) return false;
  if (p.result.kind === "rateLimited") return status === 429;
  return status >= 100 && status <= 599 && status !== 429;
}

function isResult(value: unknown): value is FileResult {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  switch (r.kind) {
    case "found":
    case "notFound":
    case "rateLimited":
      return hasOnly(r, ["kind"]);
    case "failed":
      return hasOnly(r, ["kind", "key"]) && isErrorKey(r.key);
    default:
      return false;
  }
}

const ends = (result: FileResult | PageResult) =>
  result.kind === "rateLimited" || result.kind === "failed";

function isAnswer(value: unknown, path: string): value is FileAnswer {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const a = value as Record<string, unknown>;
  if (!hasOnly(a, ["path", "status", "result"]) || a.path !== path || !isResult(a.result)) {
    return false;
  }
  const status = a.status;
  if (a.result.kind === "failed") return status === null;
  if (typeof status !== "number" || !Number.isInteger(status)) return false;
  switch (a.result.kind) {
    case "found":
      return status >= 200 && status <= 299;
    case "rateLimited":
      return status === 429;
    case "notFound":
      return status >= 100 && status <= 599 && status !== 429;
  }
}

/** Answers the audit can produce. Mirrors ExposedFiles::valid in Rust. */
export function isExposedFiles(value: unknown): value is ExposedFiles {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const f = value as Record<string, unknown>;
  if (
    !hasOnly(f, ["origin", "missingPage", "answers"]) ||
    typeof f.origin !== "string" ||
    !isWebOrigin(f.origin) ||
    !isMissingPage(f.missingPage) ||
    !Array.isArray(f.answers)
  ) {
    return false;
  }
  // A 429 or a failed request at the missing page ends the list before the files.
  if (ends(f.missingPage.result)) return f.answers.length === 0;
  if (
    f.answers.length === 0 ||
    f.answers.length > EXPOSED_FILES.length ||
    !f.answers.every((answer, index) => isAnswer(answer, EXPOSED_FILES[index]!.path))
  ) {
    return false;
  }
  const answers = f.answers as FileAnswer[];
  const last = answers.at(-1)!;
  return (
    answers.slice(0, -1).every((answer) => !ends(answer.result)) &&
    (answers.length === EXPOSED_FILES.length || ends(last.result))
  );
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
function missingPageText({ status, result }: MissingPage, t: (key: string) => string) {
  const values = { path: MISSING_PAGE, status: status ?? "" };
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
 * The origin, what the missing page showed, a row for each file found, a row for
 * the other files of each answer, the answer that ended the list, then a row for
 * the files not asked. Mirrors display_rows in Rust.
 */
export function exposedFileRows(files: ExposedFiles, t: (key: string) => string) {
  const rows: Row[] = [
    { key: "exposedFiles.origin", label: t("exposedFiles.origin"), value: files.origin },
    {
      key: "exposedFiles.missingPage",
      label: t("exposedFiles.missingPage"),
      value: missingPageText(files.missingPage, t),
    },
  ];
  const groups = new Map<string, string[]>();
  let ending: Row | undefined;
  files.answers.forEach((answer, index) => {
    const { path, found } = EXPOSED_FILES[index]!;
    const status = answer.status ?? "";
    const result = answer.result;
    switch (result.kind) {
      case "found":
        rows.push({
          key: `exposedFiles.path:${path}`,
          label: path,
          value: fill(t("exposedFiles.found"), { what: t(found), status }),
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
    rows.push({ key: `exposedFiles.group:${label}`, label, value: paths.join(", ") });
  }
  if (ending) rows.push(ending);
  if (files.answers.length < EXPOSED_FILES.length) {
    const paths = EXPOSED_FILES.slice(files.answers.length).map((file) => file.path);
    const ended = (files.answers.at(-1) ?? files.missingPage).result;
    const reason =
      ended.kind === "rateLimited" ? "exposedFiles.restRateLimited" : "exposedFiles.restFailed";
    rows.push({
      key: "exposedFiles.rest",
      label: t("exposedFiles.rest"),
      value: fill(t(reason), { paths: paths.join(", ") }),
    });
  }
  return rows;
}
