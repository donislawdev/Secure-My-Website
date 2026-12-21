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
