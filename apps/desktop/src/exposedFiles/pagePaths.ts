import { hasOnly, isRecord, isWrittenPath } from "../savedValues.ts";
import { MAX_LISTING_FOLDERS, MAX_PAGE_PATH_BYTES, MAX_SOURCE_MAPS } from "./list.ts";
import { fitsStatus, isPathResult, type PathAnswer } from "./results.ts";

/** The answers of the paths of one kind taken from the page. */
export type PagePaths =
  { kind: "pageNotRead" } | { kind: "asked"; paths: PathAnswer[]; more: boolean };

/** The endings of the name of a script file whose map is named after it. */
const SCRIPT_ENDINGS = [".js", ".mjs", ".cjs"];

/** Whether the last segment of a path names a script file, such as app.js. Mirrors script_file in Rust. */
function isScriptFile(path: string) {
  const name = (path.split("/").at(-1) ?? "").toLowerCase();
  return SCRIPT_ENDINGS.some((ending) => name.length > ending.length && name.endsWith(ending));
}

/** What a path taken from the page is asked for, with its field, limit and texts. Mirrors PageProbe in Rust. */
export interface PageProbe {
  field: "listings" | "sourceMaps";
  max: number;
  /** What this kind adds to a path as the collector of the page writes it. */
  isPath: (path: string) => boolean;
  texts: {
    label: string;
    notRead: string;
    none: string;
    asked: string;
    found: string;
    notFound: string;
    stopped: string;
    more: string;
    moreText: string;
  };
}

/** The folders of the page's files, then the maps of its scripts, in the order of the report. */
export const PAGE_PROBES: readonly PageProbe[] = [
  {
    field: "listings",
    max: MAX_LISTING_FOLDERS,
    isPath: (path) => path.length > 1 && path.endsWith("/"),
    texts: {
      label: "exposedFiles.listings",
      notRead: "exposedFiles.listingsNotRead",
      none: "exposedFiles.listingsNone",
      asked: "exposedFiles.listingsAsked",
      found: "exposedFiles.listingFound",
      notFound: "exposedFiles.listingNot",
      stopped: "exposedFiles.listingsStopped",
      more: "exposedFiles.listingsMore",
      moreText: "exposedFiles.listingsMoreText",
    },
  },
  {
    field: "sourceMaps",
    max: MAX_SOURCE_MAPS,
    isPath: (path) => path.endsWith(".map") && isScriptFile(path.slice(0, -".map".length)),
    texts: {
      label: "exposedFiles.sourceMaps",
      notRead: "exposedFiles.sourceMapsNotRead",
      none: "exposedFiles.sourceMapsNone",
      asked: "exposedFiles.sourceMapsAsked",
      found: "exposedFiles.sourceMapFound",
      notFound: "exposedFiles.sourceMapNot",
      stopped: "exposedFiles.sourceMapsStopped",
      more: "exposedFiles.sourceMapsMore",
      moreText: "exposedFiles.sourceMapsMoreText",
    },
  },
];

/** A path of this kind as the collector of the page writes it, as a parsed address writes it. Mirrors PageProbe::valid_path in Rust. */
const isPagePath = (probe: PageProbe, path: unknown): path is string =>
  typeof path === "string" &&
  path.length <= MAX_PAGE_PATH_BYTES &&
  isWrittenPath(path) &&
  probe.isPath(path);

/** Mirrors PathAnswer::valid in Rust. */
const isPathAnswer = (probe: PageProbe, value: unknown): value is PathAnswer =>
  isRecord(value) &&
  hasOnly(value, ["path", "status", "result"]) &&
  isPagePath(probe, value.path) &&
  isPathResult(value.result) &&
  fitsStatus(value.result.kind, value.status);

/** At most as many paths as the kind asks, each once. A path asked for an earlier address keeps its answer, so a stopped path can come before an asked one. Mirrors PagePaths::valid in Rust. */
export function isPagePaths(probe: PageProbe, value: unknown): value is PagePaths {
  if (!isRecord(value)) return false;
  switch (value.kind) {
    case "pageNotRead":
      return hasOnly(value, ["kind"]);
    case "asked": {
      const { paths, more } = value;
      if (
        !hasOnly(value, ["kind", "paths", "more"]) ||
        typeof more !== "boolean" ||
        !Array.isArray(paths) ||
        paths.length > probe.max ||
        !paths.every((answer) => isPathAnswer(probe, answer))
      ) {
        return false;
      }
      return new Set(paths.map((answer: PathAnswer) => answer.path)).size === paths.length;
    }
    default:
      return false;
  }
}
