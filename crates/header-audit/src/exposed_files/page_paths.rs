//! Paths taken from the audited page: the folders it loads files from, asked
//! whether they show a list of their files, and the source maps of its scripts,
//! asked whether they can be downloaded.

use super::{
    MAX_LISTING_FOLDERS, MAX_PAGE_PATH_BYTES, MAX_SOURCE_MAPS,
    body::{contains, html, json_members},
};
use crate::scan::Step;
use reqwest::{Url, header::HeaderMap};
use serde::{Deserialize, Serialize};

/// What a path taken from the audited page is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PageProbe {
    /// A folder the page loads files from: does it show a list of its files?
    Listing,
    /// The map of a script the page loads: can it be downloaded?
    SourceMap,
}

impl PageProbe {
    /// The most paths of this kind asked for one address.
    pub(crate) const fn max(self) -> usize {
        match self {
            Self::Listing => MAX_LISTING_FOLDERS,
            Self::SourceMap => MAX_SOURCE_MAPS,
        }
    }

    /// Whether `path` is one the collector of the page writes for this kind.
    fn valid_path(self, path: &str) -> bool {
        let written = path.len() <= MAX_PAGE_PATH_BYTES
            && path.starts_with('/')
            && Url::parse(&format!("https://page.invalid{path}"))
                .is_ok_and(|url| url.path() == path);
        written
            && match self {
                Self::Listing => path.len() > 1 && path.ends_with('/'),
                Self::SourceMap => path
                    .strip_suffix(".map")
                    .is_some_and(crate::page::source_maps::script_file),
            }
    }

    /// Whether the start of a 2xx answer is what is looked for.
    pub(super) fn found(self, bytes: &[u8], headers: &HeaderMap) -> bool {
        match self {
            Self::Listing => folder_listing(bytes, headers),
            Self::SourceMap => source_map(bytes),
        }
    }

    pub(super) fn step(self, sent: usize, total: usize) -> Step {
        match self {
            Self::Listing => Step::Listings { sent, total },
            Self::SourceMap => Step::SourceMaps { sent, total },
        }
    }
}

/// Paths of one kind chosen from the audited page: at most as many as its kind
/// asks, and whether the page has more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Chosen {
    pub paths: Vec<String>,
    pub more: bool,
}

impl From<(Vec<String>, bool)> for Chosen {
    fn from((paths, more): (Vec<String>, bool)) -> Self {
        Self { paths, more }
    }
}

/// The paths taken from the audited page for one address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PageFiles {
    /// The page was not read, so its files are not known.
    NotRead,
    /// The folders its files are in and the maps of its scripts.
    Read { folders: Chosen, maps: Chosen },
}

/// The answers of the paths of one kind taken from the page: the folders of its
/// files, or the maps of its scripts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
pub enum PagePaths {
    /// The page was not read, so the files it loads are not known.
    PageNotRead {},
    /// The paths chosen, in the order chosen, at most as many as the kind asks.
    /// Empty when the page loads no such file from its origin.
    Asked {
        paths: Vec<PathAnswer>,
        /// The page has more of them, not asked.
        more: bool,
    },
}

/// The answer of one path taken from the page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathAnswer {
    /// The path, such as /assets/js/ or /assets/app.js.map, as a parsed address
    /// writes it.
    pub path: String,
    /// The HTTP status, when a response came.
    pub status: Option<u16>,
    pub result: PathResult,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum PathResult {
    /// A 2xx answer whose start is what was looked for: a list of the files of
    /// the folder, or a source map.
    Found {},
    /// Any other answer: an error, a redirect, or something else.
    NotFound {},
    /// 429: the site asked to slow down. Nothing more is sent to it.
    RateLimited {},
    /// No usable response. Nothing more is sent to the origin.
    Failed { key: String },
    /// Not asked: a 429 or a failed request ended the requests to the origin
    /// before it.
    Stopped {},
}

impl PathResult {
    /// Whether nothing more is sent after this answer.
    pub(super) const fn ends(&self) -> bool {
        matches!(self, Self::RateLimited {} | Self::Failed { .. })
    }
}

/// Titles web servers give the list of the files of a folder, followed by the
/// path of the folder: Apache mod_autoindex, nginx autoindex, lighttpd
/// mod_dirlisting, ASP.NET Core and Node http-server write "Index of", Python
/// http.server "Directory listing for", Tomcat in English "Directory Listing
/// For [", Express serve-index "listing directory".
const LISTING_TITLES: [&[u8]; 4] = [
    b"<title>Index of /",
    b"<title>Directory listing for /",
    b"<title>Directory Listing For [/",
    b"<title>listing directory /",
];

/// The start of the list Go net/http writes from 1.23 on, and the line it adds
/// after it in later versions. Before 1.23 the list starts at <pre>.
const GO_HEAD: &[u8] =
    b"<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n";
const GO_COLOR_SCHEME: &[u8] = b"<meta name=\"color-scheme\" content=\"light dark\">\n";

/// Whether the start of an answer is a list of the files of a folder, as a web
/// server writes it. Every such list is served as text/html.
pub(super) fn folder_listing(bytes: &[u8], headers: &HeaderMap) -> bool {
    if !html(headers) {
        return false;
    }
    // Jetty writes "Directory: " in the title and the heading. The title alone
    // could be any page about a directory.
    let jetty = contains(bytes, b"<title>Directory: /")
        && contains(bytes, b"<h1 class=\"title\">Directory: /");
    LISTING_TITLES.iter().any(|title| contains(bytes, title)) || jetty || go_listing(bytes)
}

/// A list as Go writes it, from the first byte: <pre>, then a link to the first
/// file, or the end of the list of an empty folder.
fn go_listing(bytes: &[u8]) -> bool {
    let rest = match bytes.strip_prefix(GO_HEAD) {
        Some(rest) => rest.strip_prefix(GO_COLOR_SCHEME).unwrap_or(rest),
        None => bytes,
    };
    rest.strip_prefix(b"<pre>\n")
        .is_some_and(|rest| rest.starts_with(b"<a href=\"") || rest.starts_with(b"</pre>"))
}

/// The members of a source map (ECMA-426) other than version and file. One of
/// them at the top level next to "version": 3 tells a source map from any other
/// JSON.
const SOURCE_MAP_KEYS: [&str; 8] = [
    "mappings",
    "sources",
    "sourcesContent",
    "names",
    "sections",
    "sourceRoot",
    "ignoreList",
    "x_google_ignoreList",
];

/// Whether the start of an answer is a source map (ECMA-426): a JSON object with
/// "version": 3 and another member of a source map at its top level. Browsers
/// skip a first line that starts with )]}', and so does this. The members read
/// before the cut count, since generators often write "mappings" after the
/// whole source code in "sourcesContent".
pub(super) fn source_map(bytes: &[u8]) -> bool {
    let mut rest = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if rest.starts_with(b")]}'") {
        let Some(end) = rest.iter().position(|b| matches!(b, b'\n' | b'\r')) else {
            return false;
        };
        rest = &rest[end..];
    }
    let (mut version, mut other) = (false, false);
    json_members(rest, &["version"], &mut |name, value| match value {
        // The number 3, written 3 or 3.0 as JSON allows, not "3".
        Some(value) => version = value.as_f64() == Some(3.0),
        None => other |= SOURCE_MAP_KEYS.contains(&name),
    });
    version && other
}

impl PagePaths {
    /// The paths asked, empty when the page was not read.
    pub(crate) fn answers(&self) -> &[PathAnswer] {
        match self {
            Self::PageNotRead {} => &[],
            Self::Asked { paths, .. } => paths,
        }
    }

    /// Whether every path asked answered without what was looked for. True when
    /// none was asked: the files of the page are a sample, like the list of files.
    pub(crate) fn clean(&self) -> bool {
        self.answers()
            .iter()
            .all(|answer| answer.result == PathResult::NotFound {})
    }

    /// Answers this program can write: at most as many paths as the kind asks,
    /// each once. A path asked for an earlier address keeps its answer, so a
    /// stopped path can come before an asked one.
    pub(super) fn valid(&self, probe: PageProbe) -> bool {
        let paths = self.answers();
        paths.len() <= probe.max()
            && paths.iter().enumerate().all(|(at, answer)| {
                answer.valid(probe) && !paths[..at].iter().any(|seen| seen.path == answer.path)
            })
    }
}

impl PathAnswer {
    fn valid(&self, probe: PageProbe) -> bool {
        probe.valid_path(&self.path)
            && match (&self.result, self.status) {
                (PathResult::Found {}, Some(code)) => (200..300).contains(&code),
                (PathResult::NotFound {}, Some(code)) => (100..=599).contains(&code) && code != 429,
                (PathResult::RateLimited {}, Some(code)) => code == 429,
                (PathResult::Failed { key }, None) => {
                    crate::text::resource_key(key, "error.").is_some()
                }
                (PathResult::Stopped {}, None) => true,
                _ => false,
            }
    }
}
