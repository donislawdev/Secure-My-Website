import type { FindingStatus } from "./model.ts";

/** The cookies the responses of one audit set. Mirrors CookieInventory in Rust. */
export interface CookieInventory {
  /** Set-Cookie fields seen in every response, including those not listed. */
  observed: number;
  records: CookieRecord[];
}

export interface CookieRecord {
  /** Empty for a cookie without a name, null when the name is not shown. */
  name: string | null;
  channel: "https" | "http";
  effect: "session" | "persistent" | "removal" | "rejected";
  seconds?: number;
  secure: boolean;
  httpOnly: boolean;
  sameSite: SameSite;
  /** The Domain attribute when it matches the host, null for this host only. */
  domain: string | null;
  path: "root" | "specific";
  status: Exclude<FindingStatus, "notApplicable">;
  notes: CookieNote[];
}

/** Resource key of each SameSite state. */
export const sameSiteKeys = {
  strict: "cookie.sameSiteStrict",
  lax: "cookie.sameSiteLax",
  none: "cookie.sameSiteNoneValue",
  absent: "cookie.notSet",
  unrecognized: "cookie.unrecognized",
} as const;
type SameSite = keyof typeof sameSiteKeys;

/** Every note, in the order Rust declares them. Each has the key `cookie.<note>`. */
export const cookieNotes = [
  "rejectedCharacters",
  "rejectedSize",
  "rejectedEmpty",
  "rejectedDomain",
  "rejectedSecureOverHttp",
  "rejectedSameSiteNone",
  "rejectedSecurePrefix",
  "rejectedHostPrefix",
  "rejectedNamelessPrefix",
  "setOverHttp",
  "notSecure",
  "scriptReadable",
  "sameSiteAbsent",
  "sameSiteUnrecognized",
  "sameSiteNone",
  "sharedWithSubdomains",
  "domainTopLevel",
  "lifetimeCapped",
  "lifetimeIgnored",
] as const;
type CookieNote = (typeof cookieNotes)[number];

/** Limits shared with crates/header-audit/src/rules/cookies.rs. */
const maxRecords = 24;
const maxTextBytes = 2048;
const maxNameBytes = 64;
const maxObserved = 768;
const maxLifetimeSeconds = 34_560_000;

const recordKeys = new Set([
  "name",
  "channel",
  "effect",
  "seconds",
  "secure",
  "httpOnly",
  "sameSite",
  "domain",
  "path",
  "status",
  "notes",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const isName = (name: unknown) =>
  name === null ||
  (typeof name === "string" &&
    name.length <= maxNameBytes &&
    /^[ -~]*$/.test(name) &&
    name.trim() === name);

const isDomain = (domain: unknown) =>
  domain === null ||
  (typeof domain === "string" &&
    domain.length > 0 &&
    domain.length <= 253 &&
    !domain.startsWith(".") &&
    /^[a-z0-9.\-_:[\]]+$/.test(domain));

function isCookieRecord(value: unknown): value is CookieRecord {
  if (!isRecord(value) || Object.keys(value).some((key) => !recordKeys.has(key))) return false;
  const r = value;
  const notes = r.notes;
  if (!Array.isArray(notes) || notes.length > 8 || new Set(notes).size !== notes.length)
    return false;
  if (!notes.every((note) => (cookieNotes as readonly unknown[]).includes(note))) return false;
  const rejections = notes.filter((note: string) => note.startsWith("rejected")).length;
  const persistent =
    typeof r.seconds === "number" &&
    Number.isInteger(r.seconds) &&
    r.seconds >= 1 &&
    r.seconds <= maxLifetimeSeconds;
  return (
    isName(r.name) &&
    (r.channel === "https" || r.channel === "http") &&
    ["session", "persistent", "removal", "rejected"].includes(r.effect as string) &&
    (r.seconds === undefined || persistent) &&
    (r.effect === "persistent") === persistent &&
    typeof r.secure === "boolean" &&
    typeof r.httpOnly === "boolean" &&
    Object.hasOwn(sameSiteKeys, r.sameSite as string) &&
    isDomain(r.domain) &&
    (r.path === "root" || r.path === "specific") &&
    ["pass", "warning", "review", "info"].includes(r.status as string) &&
    (r.effect === "rejected") === (rejections === 1) &&
    (r.effect !== "rejected" || notes.length === 1)
  );
}

/** The same shapes the Rust reader accepts. */
export function isCookieInventory(value: unknown): value is CookieInventory {
  if (!isRecord(value)) return false;
  const { observed, records } = value;
  return (
    typeof observed === "number" &&
    Number.isInteger(observed) &&
    observed >= 1 &&
    observed <= maxObserved &&
    Array.isArray(records) &&
    records.length <= maxRecords &&
    records.length <= observed &&
    records.every(isCookieRecord) &&
    records.reduce(
      (sum: number, r: CookieRecord) => sum + (r.name?.length ?? 0) + (r.domain?.length ?? 0),
      0,
    ) <= maxTextBytes
  );
}

export function cookieName(record: CookieRecord, t: (key: string) => string): string {
  if (record.name === null) return t("cookie.nameWithheld");
  return record.name === "" ? t("cookie.noName") : record.name;
}

export function cookieScope(record: CookieRecord, t: (key: string) => string): string {
  const host = record.domain
    ? t("cookie.domainScope").replace("{domain}", () => record.domain ?? "")
    : t("cookie.hostOnly");
  return record.path === "specific"
    ? t("cookie.pathSpecific").replace("{scope}", () => host)
    : host;
}

export function cookieLifetime(record: CookieRecord, t: (key: string) => string): string {
  switch (record.effect) {
    case "persistent": {
      const seconds = record.seconds ?? 0;
      return t("cookie.persistent")
        .replace("{seconds}", String(seconds))
        .replace("{days}", String(Math.floor(seconds / 86_400)));
    }
    case "removal":
      return t("cookie.removal");
    case "rejected":
      return t("cookie.rejected");
    case "session":
      return t("cookie.session");
  }
}

/** The summary rows above the table. */
export function cookieRows(inventory: CookieInventory, t: (key: string) => string) {
  const rows = [
    { key: "cookie.fields", label: t("cookie.fields"), value: String(inventory.observed) },
  ];
  const omitted = inventory.observed - inventory.records.length;
  if (omitted > 0)
    rows.push({ key: "cookie.omitted", label: t("cookie.omitted"), value: String(omitted) });
  return rows;
}
