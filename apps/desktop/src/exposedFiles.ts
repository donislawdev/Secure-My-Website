import { fill } from "./i18n.ts";
import { isWebOrigin } from "./webOrigin.ts";
import en from "../../../resources/en.json" with { type: "json" };

/** The files asked for, in the order they are sent. Mirrors ExposedFile in exposed_files.rs. */
export const EXPOSED_FILES = [
  { file: "env", path: "/.env" },
  { file: "gitHead", path: "/.git/HEAD" },
  { file: "gitConfig", path: "/.git/config" },
  { file: "htpasswd", path: "/.htpasswd" },
  { file: "hgRequires", path: "/.hg/requires" },
  { file: "svnDb", path: "/.svn/wc.db" },
  { file: "serverStatus", path: "/server-status" },
  { file: "phpinfo", path: "/phpinfo.php" },
  { file: "dsStore", path: "/.DS_Store" },
] as const;
export type ExposedFile = (typeof EXPOSED_FILES)[number]["file"];

export type FileResult =
  | { kind: "found" }
  | { kind: "notFound" }
  | { kind: "rateLimited" }
  | { kind: "failed"; key: string };

export interface FileAnswer {
  file: ExposedFile;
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

function isAnswer(value: unknown, file: ExposedFile): value is FileAnswer {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const a = value as Record<string, unknown>;
  if (!hasOnly(a, ["file", "status", "result"]) || a.file !== file || !isResult(a.result)) {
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
    !f.answers.every((answer, index) => isAnswer(answer, EXPOSED_FILES[index]!.file))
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

const FOUND = {
  env: "exposedFiles.foundEnv",
  gitHead: "exposedFiles.foundGitHead",
  gitConfig: "exposedFiles.foundGitConfig",
  htpasswd: "exposedFiles.foundHtpasswd",
  hgRequires: "exposedFiles.foundHgRequires",
  svnDb: "exposedFiles.foundSvnDb",
  serverStatus: "exposedFiles.foundServerStatus",
  phpinfo: "exposedFiles.foundPhpinfo",
  dsStore: "exposedFiles.foundDsStore",
} as const satisfies Record<ExposedFile, string>;

/** The origin, one row for each file asked, then a row for the files not asked. Mirrors display_rows in Rust. */
export function exposedFileRows(files: ExposedFiles, t: (key: string) => string) {
  const rows = [
    { key: "exposedFiles.origin", label: t("exposedFiles.origin"), value: files.origin },
  ];
  files.answers.forEach((answer, index) => {
    const path = EXPOSED_FILES[index]!.path;
    const status = answer.status ?? "";
    const result = answer.result;
    const value =
      result.kind === "found"
        ? fill(t("exposedFiles.found"), { what: t(FOUND[answer.file]), status })
        : result.kind === "failed"
          ? fill(t("exposedFiles.failed"), { reason: t(result.key) })
          : fill(t(`exposedFiles.${result.kind}`), { status });
    rows.push({ key: `exposedFiles.${answer.file}`, label: path, value });
  });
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
