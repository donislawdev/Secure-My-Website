/** Names in the DNS, as the engine saves and asks about them. */

/** A name a saved report may hold. One with an underscore works, although it is no host name. */
export const isSavedName = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 253 && /^[!-~]+$/.test(value);

/** The host, then each parent domain up to the top-level one, as they were asked about. */
export const levels = (host: string) =>
  host.split(".").map((_, index, labels) => labels.slice(index).join("."));
