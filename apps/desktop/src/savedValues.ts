import en from "../../../resources/en.json" with { type: "json" };

/** Checks of single values read from a report, shared by every part of it. */

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A count as the engine saves it, in 32 bits. */
export const isCount = (value: unknown): value is number =>
  Number.isInteger(value) && (value as number) >= 0 && (value as number) <= 0xffff_ffff;

/** The status of a response. */
export const isStatus = (value: unknown): value is number =>
  Number.isInteger(value) && (value as number) >= 100 && (value as number) <= 999;

/** An address as the engine saves it: http or https, no query, fragment or user. */
export const isSavedAddress = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 2048 && /^https?:\/\/[^\s?#@]+$/.test(value);

/** The key of the message that says why a request failed. */
export const isErrorKey = (value: unknown): value is string =>
  typeof value === "string" && /^error\.[A-Za-z0-9.]{1,64}$/.test(value);

/** The key of an error this program has a text for. */
export const isErrorWithText = (value: unknown): value is string =>
  typeof value === "string" && value.startsWith("error.") && Object.hasOwn(en, value);

/** Whether a value read from a report is one of the words it may be. */
export function isOneOf<Word extends string>(
  value: unknown,
  words: readonly Word[],
): value is Word {
  return (words as readonly unknown[]).includes(value);
}

/**
 * Whether a list holds everything that was found, or as much as it may. Mirrors
 * all_or_the_most in saved.rs.
 */
export const isAllOrTheMost = (value: unknown, found: unknown, most: number): value is unknown[] =>
  Array.isArray(value) &&
  isCount(found) &&
  value.length <= most &&
  (value.length === found || (value.length === most && value.length < found));

/** Whether nothing but `keys` was saved. */
export function hasOnly(value: object, keys: readonly string[]) {
  return Object.keys(value).every((key) => keys.includes(key));
}

/** A path as a parsed address writes it, without a query or a fragment. */
export function isWrittenPath(path: string) {
  if (!path.startsWith("/")) return false;
  try {
    const url = new URL(`https://path.invalid${path}`);
    return url.pathname === path && url.search === "" && url.hash === "";
  } catch {
    return false;
  }
}
