import catalog from "../../../resources/disclosure-headers.json" with { type: "json" };

/** Headers that name software or a component. Mirrors DisclosureInventory in Rust. */
export interface DisclosureInventory {
  /** Distinct fields seen in every response, including those not listed. */
  observed: number;
  records: DisclosureRecord[];
}

export interface DisclosureRecord {
  /** The field name, spelled as in resources/disclosure-headers.json. */
  header: string;
  /** Only for headers that name software, at most 256 printable ASCII characters. */
  value?: string | null;
  reveals: Reveals;
  /** False when only a redirect of the audit sent the field. */
  finalResponse: boolean;
}

/** Resource key of what each field reveals. */
export const revealKeys = {
  version: "disclosure.version",
  software: "disclosure.software",
  component: "disclosure.component",
} as const;
type Reveals = keyof typeof revealKeys;

/** Limits shared with crates/header-audit/src/rules/disclosure.rs. */
const maxRecords = 24;
const maxTextBytes = 2048;
const maxValueBytes = 256;
const maxObserved = 769;

const kinds = new Map(catalog.map((entry) => [entry.name, entry.kind]));

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const isValue = (value: string) =>
  value.length > 0 &&
  value.length <= maxValueBytes &&
  /^[ -~]+$/.test(value) &&
  value.trim() === value;

function isDisclosureRecord(value: unknown): value is DisclosureRecord {
  if (!isRecord(value)) return false;
  const { header, reveals, finalResponse } = value;
  const shown = value.value ?? null;
  const kind = typeof header === "string" ? kinds.get(header) : undefined;
  if (typeof finalResponse !== "boolean" || !Object.hasOwn(revealKeys, reveals as string))
    return false;
  if (kind === "component") return reveals === "component" && shown === null;
  return (
    kind === "software" &&
    reveals !== "component" &&
    (shown === null || (typeof shown === "string" && isValue(shown)))
  );
}

/** The same shapes the Rust reader accepts. */
export function isDisclosureInventory(value: unknown): value is DisclosureInventory {
  if (!isRecord(value)) return false;
  const { observed, records } = value;
  if (
    typeof observed !== "number" ||
    !Number.isInteger(observed) ||
    observed < 1 ||
    observed > maxObserved ||
    !Array.isArray(records) ||
    records.length === 0 ||
    records.length > maxRecords ||
    records.length > observed ||
    !records.every(isDisclosureRecord)
  )
    return false;
  const list = records as DisclosureRecord[];
  const text = list.reduce((sum, r) => sum + (r.value?.length ?? 0), 0);
  // Software values withheld from the report may repeat. Anything else is listed once.
  const distinct = list.every(
    (r, i) =>
      (r.value == null && r.reveals !== "component") ||
      !list.slice(0, i).some((earlier) => earlier.header === r.header && earlier.value == r.value),
  );
  return text <= maxTextBytes && distinct;
}

/** The totals above the table. */
export function disclosureRows(inventory: DisclosureInventory, t: (key: string) => string) {
  const rows = [
    {
      key: "disclosure.fields",
      label: t("disclosure.fields"),
      value: String(inventory.observed),
    },
  ];
  const omitted = inventory.observed - inventory.records.length;
  if (omitted > 0)
    rows.push({
      key: "disclosure.omitted",
      label: t("disclosure.omitted"),
      value: String(omitted),
    });
  return rows;
}

/** One table row per listed field: its value or why there is none, and what it reveals. */
export function disclosureTable(inventory: DisclosureInventory, t: (key: string) => string) {
  return inventory.records.map((record, index) => {
    const value =
      record.value ??
      t(record.reveals === "component" ? "disclosure.valueNotKept" : "disclosure.valueWithheld");
    const reveals = [t(revealKeys[record.reveals])];
    if (!record.finalResponse) reveals.push(t("disclosure.redirectOnly"));
    return {
      key: `${index}`,
      header: record.header,
      value,
      recorded: record.value != null,
      reveals: reveals.join("\n"),
    };
  });
}
