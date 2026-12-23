import { fill } from "../i18n.ts";
import { hasOnly, isErrorWithText, isRecord, isWrittenPath } from "../savedValues.ts";
import { EXPOSED_FILES, MAX_OWN_PATH_BYTES, MAX_OWN_PATHS, MISSING_PAGE } from "./list.ts";

/** `.` or `..`, also with the dots encoded as %2e. Mirrors dot_segment in Rust. */
const isDotSegment = (segment: string) =>
  [".", ".."].includes(segment.toLowerCase().replaceAll("%2e", "."));

/** The bytes of `text` with each % and two hex digits decoded. Mirrors decoded in Rust. */
function decoded(text: string): number[] {
  const bytes = [...new TextEncoder().encode(text)];
  const out: number[] = [];
  for (let index = 0; index < bytes.length; index++) {
    const pair = String.fromCodePoint(bytes[index + 1] ?? 0, bytes[index + 2] ?? 0);
    if (bytes[index] === 0x25 && /^[0-9a-fA-F]{2}$/.test(pair)) {
      out.push(Number.parseInt(pair, 16));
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
  const name = String.fromCodePoint(...(end === -1 ? bytes : bytes.slice(0, end)));
  return name.toLowerCase() === "heapdump";
}

/** The paths of a user as the parser writes them. Mirrors own::valid_list in Rust. */
export function isOwnPaths(value: unknown): value is string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_OWN_PATHS) return false;
  const asked = new Set(["/", MISSING_PAGE, ...EXPOSED_FILES.map((file) => file.path)]);
  return value.every(
    (path, index) =>
      typeof path === "string" &&
      new TextEncoder().encode(path).length <= MAX_OWN_PATH_BYTES &&
      isWrittenPath(path) &&
      !path.startsWith("//") &&
      !path.split("/").some(isDotSegment) &&
      !asked.has(path) &&
      !isHarmful(path) &&
      !value.slice(0, index).includes(path),
  );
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
    isRecord(value) &&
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
  const raw = isRecord(value) ? value : { key: value };
  if (!isErrorWithText(raw.key)) return { key: fallback };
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
