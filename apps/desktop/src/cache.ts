import { isDecimalSeconds } from "./decimalSeconds.ts";

/** Cache-Control directives the app understands, in RFC spelling. Mirrors Directive in Rust. */
export const cacheDirectives = [
  "max-age",
  "s-maxage",
  "no-cache",
  "no-store",
  "private",
  "public",
  "must-revalidate",
  "proxy-revalidate",
  "must-understand",
  "no-transform",
  "immutable",
  "stale-while-revalidate",
  "stale-if-error",
] as const;
export type CacheDirective = (typeof cacheDirectives)[number];

/** Notes in the order a report keeps them. Mirrors Note in Rust. */
export const cacheNotes = [
  "mustUnderstand",
  "qualifiedPrivate",
  "qualifiedNoCache",
  "repeated",
  "invalidLifetime",
  "unreadable",
  "staleWhileRevalidate",
  "staleIfError",
  "varyAll",
  "pragma",
] as const;
export type CacheNote = (typeof cacheNotes)[number];

/** What one kind of cache may do with the response. `reuses` holds seconds above zero. */
export type CacheReuse = "notStored" | "afterCheck" | "perToken" | "heuristic" | { reuses: string };

/** What the final response lets caches do. Mirrors CachePolicy in Rust. */
export interface CachePolicy {
  /** Recognized directives, each once, in the order sent. Values are not kept. */
  directives: CacheDirective[];
  /** Directives the app does not know. */
  otherDirectives: number;
  /** The browser of the user who made the request. */
  browser: CacheReuse;
  /** Caches that serve many users, such as a CDN or a proxy. */
  shared: CacheReuse;
  notes: CacheNote[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const reuseWords: readonly unknown[] = ["notStored", "afterCheck", "perToken", "heuristic"];

function isReuse(value: unknown): value is CacheReuse {
  return (
    reuseWords.includes(value) ||
    (isRecord(value) &&
      Object.keys(value).length === 1 &&
      isDecimalSeconds(value.reuses) &&
      value.reuses !== "0")
  );
}

const noteOrder = (note: unknown) => (cacheNotes as readonly unknown[]).indexOf(note);

/** The same shapes the Rust reader accepts. */
export function isCachePolicy(value: unknown): value is CachePolicy {
  if (!isRecord(value)) return false;
  const { directives, otherDirectives, browser, shared, notes } = value;
  return (
    Array.isArray(directives) &&
    directives.every((d) => (cacheDirectives as readonly unknown[]).includes(d)) &&
    new Set(directives).size === directives.length &&
    typeof otherDirectives === "number" &&
    Number.isInteger(otherDirectives) &&
    otherDirectives >= 0 &&
    otherDirectives <= 65535 &&
    isReuse(browser) &&
    browser !== "perToken" &&
    isReuse(shared) &&
    Array.isArray(notes) &&
    notes.every(
      (note, i) => noteOrder(note) >= 0 && (i === 0 || noteOrder(notes[i - 1]) < noteOrder(note)),
    )
  );
}

/** Both caches, the directives and one row per note. Mirrors CachePolicy::rows in Rust. */
export function cacheRows(policy: CachePolicy, t: (key: string) => string) {
  const reuse = (value: CacheReuse) =>
    typeof value === "object"
      ? t("cache.reuse.seconds").replace("{seconds}", () => value.reuses)
      : t(`cache.reuse.${value}`);
  const parts: string[] = [...policy.directives];
  if (policy.otherDirectives > 0)
    parts.push(t("cache.otherDirectives").replace("{count}", String(policy.otherDirectives)));
  const rows = [
    { key: "cache.browser", label: t("cache.browser"), value: reuse(policy.browser) },
    { key: "cache.shared", label: t("cache.shared"), value: reuse(policy.shared) },
    {
      key: "cache.directives",
      label: t("cache.directives"),
      value: parts.length > 0 ? parts.join(", ") : t("cache.directivesNone"),
    },
  ];
  for (const note of policy.notes)
    rows.push({
      key: `cache.note.${note}`,
      label: t("cache.note"),
      value: t(`cache.note.${note}`),
    });
  return rows;
}
