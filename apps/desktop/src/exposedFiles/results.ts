import { hasOnly, isErrorWithText, isRecord } from "../savedValues.ts";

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

/** Found: a list of the files of the folder, or a source map. */
export type PathResult =
  | { kind: "found" }
  | { kind: "notFound" }
  | { kind: "rateLimited" }
  | { kind: "failed"; key: string }
  | { kind: "stopped" };

/** One path taken from the page, such as /assets/js/ or /assets/app.js.map, and its answer. */
export interface PathAnswer {
  path: string;
  status: number | null;
  result: PathResult;
}

/** Whether `value` is an ending of one request, with nothing else saved in it. */
function isResultOf(kinds: readonly string[], value: unknown): boolean {
  if (!isRecord(value) || typeof value.kind !== "string" || !kinds.includes(value.kind)) {
    return false;
  }
  return value.kind === "failed"
    ? hasOnly(value, ["kind", "key"]) && isErrorWithText(value.key)
    : hasOnly(value, ["kind"]);
}

const fileResults = ["found", "notFound", "rateLimited", "failed"];

export const isFileResult = (value: unknown): value is FileResult => isResultOf(fileResults, value);

export const isPathResult = (value: unknown): value is PathResult =>
  isResultOf([...fileResults, "stopped"], value);

/** Any status of a response except 429, which ends the requests. */
export const isOtherStatus = (status: unknown): status is number =>
  typeof status === "number" &&
  Number.isInteger(status) &&
  status >= 100 &&
  status <= 599 &&
  status !== 429;

/** Whether the status saved with a result is one it can come with. */
export function fitsStatus(kind: PathResult["kind"], status: unknown): boolean {
  switch (kind) {
    case "found":
      return isOtherStatus(status) && isSuccess(status);
    case "notFound":
      return isOtherStatus(status);
    case "rateLimited":
      return status === 429;
    case "failed":
    case "stopped":
      return status === null;
  }
}

/** A 2xx answer. */
export const isSuccess = (status: number | null) =>
  status !== null && status >= 200 && status <= 299;
