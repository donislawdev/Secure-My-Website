//! The answers as the report keeps them, for the origin and for the first folder of
//! an address, and which answers this program can write.

use super::{
    kinds::FILES,
    missing_page::{MissingPage, PageResult},
    own,
    page_paths::{PagePaths, PageProbe, PathResult},
};
use reqwest::Url;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExposedFiles {
    /// The origin asked, which can differ from the address entered.
    pub origin: String,
    /// The answer to [`MISSING_PAGE`], asked first.
    pub missing_page: MissingPage,
    /// One answer for each file asked, in list order, then for each path in
    /// `own_paths`. Shorter when a 429 or a failed request ended the list, and
    /// empty when the missing page did.
    pub answers: Vec<FileAnswer>,
    /// The paths the user added, when there are any. Absent, never null or empty.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_own_paths"
    )]
    pub own_paths: Option<Vec<String>>,
    /// The first folder of the address, when it has one. Absent, never null.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_folder"
    )]
    pub folder: Option<Folder>,
    /// Whether the folders the page loads files from show a list of their files.
    pub listings: PagePaths,
    /// Whether the scripts the page loads have a source map next to them.
    pub source_maps: PagePaths,
}

fn deserialize_own_paths<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(deserializer).map(Some)
}

fn deserialize_folder<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Folder>, D::Error> {
    Folder::deserialize(deserializer).map(Some)
}

/// The first folder of the address, such as /app/ for /app/page, where an
/// application can be published apart from the rest of the site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
pub enum Folder {
    /// The missing page and the files, asked in the folder.
    Asked {
        path: String,
        missing_page: MissingPage,
        answers: Vec<FileAnswer>,
    },
    /// Not asked: the scan already asked [`MAX_FOLDERS`] folders of the origin.
    OverLimit { path: String },
    /// Not asked: a 429 or a failed request ended the list of the origin, or of
    /// a folder of it asked before, so the site gets no more requests.
    Stopped { path: String },
}

impl Folder {
    pub fn path(&self) -> &str {
        match self {
            Self::Asked { path, .. } | Self::OverLimit { path } | Self::Stopped { path } => path,
        }
    }
}

/// The answers of one place, the origin or one of its folders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    pub missing_page: MissingPage,
    pub answers: Vec<FileAnswer>,
}

impl List {
    /// Whether a 429 or a failed request ended the list.
    pub(super) fn ended(&self) -> bool {
        ListRef {
            base: "",
            missing_page: &self.missing_page,
            answers: &self.answers,
            own: &[],
        }
        .ended()
    }
}

/// One list as it is kept in the report.
#[derive(Clone, Copy)]
pub(crate) struct ListRef<'a> {
    /// Put before each path: empty at the origin, /app in the folder /app/.
    pub base: &'a str,
    pub missing_page: &'a MissingPage,
    pub answers: &'a [FileAnswer],
    /// The paths the user added, asked after the files. Empty in a folder.
    pub own: &'a [String],
}

impl<'a> ListRef<'a> {
    /// Every path of the list in the order asked: the files, then the paths the
    /// user added.
    pub(super) fn paths(self) -> impl Iterator<Item = &'a str> {
        FILES
            .iter()
            .map(|file| file.path)
            .chain(self.own.iter().map(String::as_str))
    }

    pub(super) fn len(self) -> usize {
        FILES.len() + self.own.len()
    }

    /// Whether a 429 or a failed request ended the list, also at its last path.
    fn ended(self) -> bool {
        self.missing_page.result.ends()
            || self.answers.last().is_some_and(|last| last.result.ends())
    }

    /// Whether the missing page and every path were asked and none was found.
    pub(crate) fn clean(self) -> bool {
        self.missing_page.result == PageResult::Other {}
            && self.answers.len() == self.len()
            && self
                .answers
                .iter()
                .all(|answer| answer.result == FileResult::NotFound {})
    }

    /// The missing page, then the paths in list order from the first, and nothing
    /// after a 429 or a failed request.
    fn valid(self) -> bool {
        if !self.missing_page.valid() {
            return false;
        }
        if self.missing_page.result.ends() {
            return self.answers.is_empty();
        }
        !self.answers.is_empty()
            && self.answers.len() <= self.len()
            && self
                .answers
                .iter()
                .zip(self.paths())
                .all(|(answer, path)| answer.path == path && answer.valid())
            && self.answers[..self.answers.len() - 1]
                .iter()
                .all(|answer| !answer.result.ends())
            && (self.answers.len() == self.len()
                || self.answers.last().is_some_and(|last| last.result.ends()))
    }
}

/// The first folder of `target`, such as /app/ for /app/page and for /app/, as
/// the address writes it. None for /, /app and /index.php.
pub(crate) fn first_folder(target: &Url) -> Option<String> {
    let mut segments = target.path_segments()?;
    let first = segments.next()?;
    // A folder is followed by something, even by an empty name as in /app/.
    segments.next()?;
    (!first.is_empty()).then(|| format!("/{first}/"))
}

/// A folder as [`first_folder`] writes it: one segment, as a parsed address
/// writes it.
pub(super) fn valid_folder(path: &str) -> bool {
    Url::parse(&format!("https://folder.invalid{path}"))
        .is_ok_and(|url| url.path() == path && first_folder(&url).as_deref() == Some(path))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileAnswer {
    /// The path asked, one of [`FILES`].
    pub path: String,
    /// The HTTP status, when a response came.
    pub status: Option<u16>,
    pub result: FileResult,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum FileResult {
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// A 2xx answer whose start looks like the file.
    Found {},
    /// Any other answer: a redirect, 401, 403, 404, an error page, or a 2xx answer
    /// that is not the file, such as a page a site shows for every address.
    NotFound {},
    /// 429: the site asked to slow down. Nothing more is sent to it.
    RateLimited {},
    /// No usable response. Nothing more is sent to the origin.
    Failed { key: String },
}

impl FileResult {
    /// Whether nothing more is sent after this answer.
    pub(super) const fn ends(&self) -> bool {
        matches!(self, Self::RateLimited {} | Self::Failed { .. })
    }
}

impl ExposedFiles {
    /// The list of the origin, then the list of the folder when it was asked.
    pub(crate) fn lists(&self) -> impl Iterator<Item = ListRef<'_>> {
        let folder = match &self.folder {
            Some(Folder::Asked {
                path,
                missing_page,
                answers,
            }) => Some(ListRef {
                base: path.trim_end_matches('/'),
                missing_page,
                answers,
                own: &[],
            }),
            _ => None,
        };
        std::iter::once(self.root()).chain(folder)
    }

    /// The list of the origin, with the paths the user added.
    fn root(&self) -> ListRef<'_> {
        ListRef {
            base: "",
            missing_page: &self.missing_page,
            answers: &self.answers,
            own: self.own_paths.as_deref().unwrap_or_default(),
        }
    }

    /// The paths taken from the page, each with its kind: the folders of its
    /// files, then the maps of its scripts.
    pub(crate) fn page_paths(&self) -> [(PageProbe, &PagePaths); 2] {
        [
            (PageProbe::Listing, &self.listings),
            (PageProbe::SourceMap, &self.source_maps),
        ]
    }

    /// Answers this program can write: a web origin, its list with the paths the
    /// user added, then a folder of one segment. Once the list of the origin
    /// ended, the folder is stopped. A folder asked before in the scan can stop it
    /// as well, so a stopped folder may follow a complete list.
    pub(crate) fn valid(&self) -> bool {
        let root = self.root();
        if !crate::rules::cors::supported_origin(&self.origin)
            || self
                .own_paths
                .as_deref()
                .is_some_and(|own| !own::valid_list(own))
            || !root.valid()
        {
            return false;
        }
        // The origin is asked first for each address, so once its list ended no
        // path taken from a page was asked, now or for an earlier address.
        for (probe, paths) in self.page_paths() {
            if !paths.valid(probe)
                || (root.ended()
                    && paths
                        .answers()
                        .iter()
                        .any(|answer| answer.result != PathResult::Stopped {}))
            {
                return false;
            }
        }
        let Some(folder) = &self.folder else {
            return true;
        };
        valid_folder(folder.path())
            && match folder {
                Folder::Asked { .. } => {
                    !root.ended() && self.lists().nth(1).is_some_and(ListRef::valid)
                }
                Folder::OverLimit { .. } => !root.ended(),
                Folder::Stopped { .. } => true,
            }
    }
}

impl FileAnswer {
    fn valid(&self) -> bool {
        match (&self.result, self.status) {
            (FileResult::Failed { key }, None) => {
                crate::text::resource_key(key, "error.").is_some()
            }
            (FileResult::Found {}, Some(code)) => (200..300).contains(&code),
            (FileResult::RateLimited {}, Some(code)) => code == 429,
            (FileResult::NotFound {}, Some(code)) => (100..=599).contains(&code) && code != 429,
            _ => false,
        }
    }
}
