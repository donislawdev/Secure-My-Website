import { fill } from "./i18n.ts";
import { isWebOrigin } from "./webOrigin.ts";
import en from "../../../resources/en.json" with { type: "json" };
import list from "../../../resources/exposed-files.json" with { type: "json" };

/**
 * The files asked for, in the order they are sent, with the text that says what a
 * found file is. Written from FILES in exposed_files.rs by a Rust test.
 */
export const EXPOSED_FILES: readonly { path: string; found: string }[] = list;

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

/** Which files of the origin the audit ended on could be downloaded. */
export interface ExposedFiles {
  origin: string;
  answers: FileAnswer[];
}

function hasOnly(value: object, keys: readonly string[]) {
  return Object.keys(value).every((key) => keys.includes(key));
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
      return (
        hasOnly(r, ["kind", "key"]) &&
        typeof r.key === "string" &&
        r.key.startsWith("error.") &&
        Object.hasOwn(en, r.key)
      );
    default:
      return false;
  }
}

const ends = (result: FileResult) => result.kind === "rateLimited" || result.kind === "failed";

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
    !hasOnly(f, ["origin", "answers"]) ||
    typeof f.origin !== "string" ||
    !isWebOrigin(f.origin) ||
    !Array.isArray(f.answers) ||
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

/**
 * The origin, a row for each file found, a row for the other files of each
 * answer, the answer that ended the list, then a row for the files not asked.
 * Mirrors display_rows in Rust.
 */
export function exposedFileRows(files: ExposedFiles, t: (key: string) => string) {
  const rows: Row[] = [
    { key: "exposedFiles.origin", label: t("exposedFiles.origin"), value: files.origin },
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
  const last = files.answers.at(-1);
  if (last && files.answers.length < EXPOSED_FILES.length) {
    const paths = EXPOSED_FILES.slice(files.answers.length).map((file) => file.path);
    const reason =
      last.result.kind === "rateLimited"
        ? "exposedFiles.restRateLimited"
        : "exposedFiles.restFailed";
    rows.push({
      key: "exposedFiles.rest",
      label: t("exposedFiles.rest"),
      value: fill(t(reason), { paths: paths.join(", ") }),
    });
  }
  return rows;
}
