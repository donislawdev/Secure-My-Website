import en from "../../../resources/en.json" with { type: "json" };
import { maxScanAddresses } from "./scan.ts";
import { fill, type Translate } from "./i18n.ts";
import { isRecord } from "./savedValues.ts";

/** Mirrors MAX_FOUND_PAGES in Rust. */
export const maxFoundPages = 10_000;
/** Pages drawn for one section. The others are found with the filter. */
export const maxPagesPerSection = 100;
/** Pages drawn in the whole list, so a large site stays quick to draw and to scroll. */
export const maxPagesShown = 400;
/** Mirrors MAX_TARGET_BYTES in Rust, counted in characters, which are never more. */
const maxAddressLength = 4096;
/** A section is an origin and one segment of a path, so at most two addresses long. */
const maxSectionLength = 2 * maxAddressLength;
/** Every note of the result at once is fewer than this. */
const maxNotes = 24;
/** A file name in any file system is shorter. */
const maxFileNameLength = 1024;

export interface FoundPage {
  /** The canonical address a scan would request, query included. */
  address: string;
  /** The origin and the first segment of the path. */
  section: string;
  level: number;
}

/** A text about the result: a resource key and the values of its placeholders. */
export interface PageNote {
  key: string;
  values: Record<string, string>;
}

/** Found pages to choose from, as the backend sends them. */
export interface PageChoice {
  pages: FoundPage[];
  /** Positions in `pages` of the suggested sample, in the order it was picked. */
  suggested: number[];
  source: PageNote;
  notes: PageNote[];
  /** Some pages of the source may be missing from the result. */
  mayMissPages: boolean;
  /** The name of the file the pages were read from, never its folder. */
  fileName?: string;
}

/** Why no pages could be found. The values fill the places of the same name in the message. */
export interface PagesError {
  key: string;
  count?: number;
  /** Where the address entered redirects to. */
  address?: string;
}

const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

const knownKey = (key: unknown, prefix: string): key is string =>
  typeof key === "string" && key.startsWith(prefix) && Object.hasOwn(en, key);

function isNote(value: unknown, prefix: string): value is PageNote {
  if (!isRecord(value) || !knownKey(value.key, prefix) || !isRecord(value.values)) return false;
  const values = Object.entries(value.values);
  return (
    values.length <= 3 &&
    values.every(
      ([name, text]) =>
        /^[a-z]+$/.test(name) && typeof text === "string" && text.length <= maxSectionLength,
    )
  );
}

function isPage(value: unknown): value is FoundPage {
  return (
    isRecord(value) &&
    typeof value.address === "string" &&
    value.address.length > 0 &&
    value.address.length <= maxAddressLength &&
    typeof value.section === "string" &&
    value.section.length <= maxSectionLength &&
    isCount(value.level)
  );
}

export function isPageChoice(value: unknown): value is PageChoice {
  if (!isRecord(value) || !Array.isArray(value.pages) || !Array.isArray(value.suggested)) {
    return false;
  }
  const pages = value.pages;
  const suggested = value.suggested;
  return (
    pages.length <= maxFoundPages &&
    pages.every(isPage) &&
    suggested.length <= maxScanAddresses &&
    suggested.every((index) => isCount(index) && index < pages.length) &&
    new Set(suggested).size === suggested.length &&
    isNote(value.source, "pages.source") &&
    Array.isArray(value.notes) &&
    value.notes.length <= maxNotes &&
    value.notes.every((note) => isNote(note, "pages.note")) &&
    typeof value.mayMissPages === "boolean" &&
    (value.fileName === undefined ||
      (typeof value.fileName === "string" && value.fileName.length <= maxFileNameLength))
  );
}

/** A known error from the backend, or the fallback when the answer is not one. */
export function pagesError(value: unknown, fallback: string): PagesError {
  const raw = isRecord(value) ? value : { key: value };
  const known = knownKey(raw.key, "pages.") || knownKey(raw.key, "error.");
  const error: PagesError = { key: known ? (raw.key as string) : fallback };
  if (known && isCount(raw.count)) error.count = raw.count;
  if (known && typeof raw.address === "string" && raw.address.length <= maxAddressLength) {
    error.address = raw.address;
  }
  return error;
}

export function pagesErrorText(error: PagesError, t: Translate): string {
  const { key, count, address } = error;
  return fill(t(key), {
    ...(count === undefined ? {} : { count }),
    ...(address === undefined ? {} : { address }),
  });
}

export function noteText(note: PageNote, t: Translate): string {
  return fill(t(note.key), note.values);
}

/** Where the pages came from, with the name of the file when there is one. */
export function sourceText(choice: PageChoice, t: Translate): string {
  const source = noteText(choice.source, t);
  return choice.fileName === undefined
    ? fill(t("pages.from"), { source })
    : fill(t("pages.fromFile"), { source, name: choice.fileName });
}

export function summaryText(choice: PageChoice, t: Translate): string {
  return fill(t("pages.summary"), {
    pages: choice.pages.length,
    sections: sectionsOf(choice).size,
    suggested: choice.suggested.length,
  });
}

/** The positions of the pages of each section, sections in the order of their first page. */
function sectionsOf(choice: PageChoice, keep?: (index: number) => boolean) {
  const sections = new Map<string, number[]>();
  choice.pages.forEach((page, index) => {
    if (keep && !keep(index)) return;
    const pages = sections.get(page.section);
    if (pages) pages.push(index);
    else sections.set(page.section, [index]);
  });
  return sections;
}

/** What the filter looks at for each page, made at the first filter of a result. Decoding
 * thousands of addresses again at every key takes longer than drawing the list. */
const searchTexts = new WeakMap<PageChoice, string[]>();

function searchTextsOf(choice: PageChoice): string[] {
  let texts = searchTexts.get(choice);
  if (!texts) {
    texts = choice.pages.map((page) => searchable(page.address));
    searchTexts.set(choice, texts);
  }
  return texts;
}

/** The address as a person reads it too, so a filter with "é" finds "%C3%A9". */
function searchable(address: string): string {
  let decoded = address;
  try {
    decoded = decodeURI(address);
  } catch {
    // A malformed escape stays as it is.
  }
  return `${address} ${decoded}`.toLowerCase();
}

/** One page the list draws. */
export interface ShownPage {
  /** The position in `pages`. */
  index: number;
  address: string;
  suggested: boolean;
}

export interface PageSection {
  name: string;
  /** Pages of the section, with or without the filter. */
  total: number;
  /** Pages of the section that match the filter. */
  matches: number;
  shown: ShownPage[];
  /** Matching pages of the section the list has no room for. */
  more: number;
}

/** What the list draws for a filter. */
export interface PageView {
  sections: PageSection[];
  /** Pages that match the filter, drawn or not. */
  matches: number;
  /** Matching pages in sections the list has no room for. */
  inOtherSections: number;
}

export function pageView(choice: PageChoice, filter: string): PageView {
  const needle = filter.trim().toLowerCase();
  const texts = needle === "" ? null : searchTextsOf(choice);
  const groups = sectionsOf(choice, texts ? (index) => texts[index]!.includes(needle) : undefined);
  const totals = texts ? sectionsOf(choice) : groups;
  const suggested = new Set(choice.suggested);
  const sections: PageSection[] = [];
  let matches = 0;
  let room = maxPagesShown;
  let inOtherSections = 0;
  for (const [name, pages] of groups) {
    matches += pages.length;
    if (room === 0) {
      inOtherSections += pages.length;
      continue;
    }
    const shown = pages.slice(0, Math.min(maxPagesPerSection, room)).map((index) => ({
      index,
      address: choice.pages[index]!.address,
      suggested: suggested.has(index),
    }));
    room -= shown.length;
    sections.push({
      name,
      total: totals.get(name)?.length ?? pages.length,
      matches: pages.length,
      shown,
      more: pages.length - shown.length,
    });
  }
  return { sections, matches, inOtherSections };
}

/** How many pages a section has, or how many of them match the filter. */
export function sectionCountText(section: PageSection, t: Translate): string {
  return section.matches === section.total
    ? fill(t("pages.sectionCount"), { count: section.total })
    : fill(t("pages.sectionMatches"), { count: section.matches, total: section.total });
}

/** Positions of the chosen pages. */
export type Selection = ReadonlySet<number>;

export function suggestedSelection(choice: PageChoice): Selection {
  return new Set(choice.suggested.slice(0, maxScanAddresses));
}

/** A page added or removed. A scan checks at most 20, so a 21st is not added. */
export function toggled(selection: Selection, index: number, on: boolean): Selection {
  if (on === selection.has(index) || (on && selection.size >= maxScanAddresses)) return selection;
  const next = new Set(selection);
  if (on) next.add(index);
  else next.delete(index);
  return next;
}

/** The chosen addresses in the order the list shows them: by section, then as found. */
export function selectedAddresses(choice: PageChoice, selection: Selection): string[] {
  return [...sectionsOf(choice).values()]
    .flat()
    .filter((index) => selection.has(index))
    .map((index) => choice.pages[index]!.address);
}

export function selectedText(selection: Selection, t: Translate): string {
  return fill(t(selection.size >= maxScanAddresses ? "pages.selectedFull" : "pages.selected"), {
    selected: selection.size,
    limit: maxScanAddresses,
  });
}
