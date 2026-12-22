import list from "../../../../resources/exposed-files.json" with { type: "json" };

// Written from exposed_files/kinds.rs by a Rust test, so the window asks about nothing
// the engine does not.

/** The address asked first, which no site has, so its answer is the error page. */
export const MISSING_PAGE: string = list.missingPage;

/** The files asked for, in the order they are sent, with the text that says what a found file is. */
export const EXPOSED_FILES: readonly { path: string; found: string }[] = list.files;

/** The most requests one site or one folder gets: the missing page, then each file. */
export const EXPOSED_FILE_REQUESTS = EXPOSED_FILES.length + 1;

/** The most folders of one site asked in one scan. */
export const MAX_FOLDERS: number = list.maxFolders;

/** The time the list of one site or one folder may take, in seconds. */
export const LIST_SECONDS: number = list.listSeconds;

/** The most folders of the files of one page asked whether they list their files. */
export const MAX_LISTING_FOLDERS: number = list.maxListingFolders;

/** The most scripts of one page whose source maps are asked for. */
export const MAX_SOURCE_MAPS: number = list.maxSourceMaps;

/** The longest path taken from a page, as an address writes it. */
export const MAX_PAGE_PATH_BYTES: number = list.maxPagePathBytes;

/** The most paths a user can add, and the longest one as an address writes it. */
export const MAX_OWN_PATHS: number = list.maxOwnPaths;
export const MAX_OWN_PATH_BYTES: number = list.maxOwnPathBytes;

/** The text of each debug page and server, by the name the report writes. */
export const DEBUG_PAGES: Readonly<Record<string, string>> = list.debugPages;
export const SERVERS: Readonly<Record<string, string>> = list.servers;

/** Every path of a list in the order asked: the files, then the paths the user added. */
export const listPaths = (own: readonly string[]) => [
  ...EXPOSED_FILES.map((file) => file.path),
  ...own,
];
