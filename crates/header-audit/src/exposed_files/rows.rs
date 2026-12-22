//! The rows a report shows under this check.

use super::{
    MAX_FOLDERS, MISSING_PAGE,
    answers::{ExposedFiles, FileAnswer, FileResult, Folder, ListRef},
    kinds::listed,
    missing_page::PageResult,
    page_paths::{PagePaths, PageProbe, PathAnswer, PathResult},
};
use crate::text::Language;

/// The texts of the rows of one kind of path taken from the page.
struct PageTexts {
    label: &'static str,
    not_read: &'static str,
    none: &'static str,
    asked: &'static str,
    found: &'static str,
    not_found: &'static str,
    stopped: &'static str,
    more: &'static str,
    more_text: &'static str,
}

impl PageProbe {
    const fn texts(self) -> PageTexts {
        match self {
            Self::Listing => PageTexts {
                label: "exposedFiles.listings",
                not_read: "exposedFiles.listingsNotRead",
                none: "exposedFiles.listingsNone",
                asked: "exposedFiles.listingsAsked",
                found: "exposedFiles.listingFound",
                not_found: "exposedFiles.listingNot",
                stopped: "exposedFiles.listingsStopped",
                more: "exposedFiles.listingsMore",
                more_text: "exposedFiles.listingsMoreText",
            },
            Self::SourceMap => PageTexts {
                label: "exposedFiles.sourceMaps",
                not_read: "exposedFiles.sourceMapsNotRead",
                none: "exposedFiles.sourceMapsNone",
                asked: "exposedFiles.sourceMapsAsked",
                found: "exposedFiles.sourceMapFound",
                not_found: "exposedFiles.sourceMapNot",
                stopped: "exposedFiles.sourceMapsStopped",
                more: "exposedFiles.sourceMapsMore",
                more_text: "exposedFiles.sourceMapsMoreText",
            },
        }
    }
}

impl ExposedFiles {
    /// The origin and the rows of its list, then the folder and the rows of its
    /// list. Each list shows what the missing page showed, a row for each file
    /// found, a row for the other files of each answer, the answer that ended it
    /// and the files not asked. Files are grouped by answer, so a list of many
    /// files stays short to read.
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let mut rows = vec![(
            language.text("exposedFiles.origin").to_owned(),
            self.origin.clone(),
        )];
        let mut lists = self.lists();
        if let Some(root) = lists.next() {
            root.push_rows(language, &mut rows);
        }
        if let Some(folder) = &self.folder {
            let path = ("path", folder.path().to_owned());
            let value = match folder {
                Folder::Asked { .. } => fill(language, "exposedFiles.folderAsked", [path]),
                Folder::OverLimit { .. } => fill(
                    language,
                    "exposedFiles.folderOverLimit",
                    [path, ("count", MAX_FOLDERS.to_string())],
                ),
                Folder::Stopped { .. } => fill(language, "exposedFiles.folderStopped", [path]),
            };
            rows.push((language.text("exposedFiles.folder").to_owned(), value));
        }
        for folder in lists {
            folder.push_rows(language, &mut rows);
        }
        for (probe, paths) in self.page_paths() {
            paths.push_rows(probe, language, &mut rows);
        }
        rows
    }
}

/// A text with its values filled in.
fn fill<const N: usize>(language: Language, key: &str, values: [(&str, String); N]) -> String {
    crate::text::fill(language.text(key), &values.into_iter().collect())
}

impl PagePaths {
    /// How many paths of this kind the page has, a row for each path where what
    /// was looked for was found, a row for the other paths of each answer, the
    /// answers that ended the requests, the paths not asked and whether there are
    /// more.
    pub(super) fn push_rows(
        &self,
        probe: PageProbe,
        language: Language,
        rows: &mut Vec<(String, String)>,
    ) {
        let texts = probe.texts();
        let label = language.text(texts.label).to_owned();
        let Self::Asked { paths, more } = self else {
            rows.push((label, language.text(texts.not_read).to_owned()));
            return;
        };
        let value = if paths.is_empty() && !more {
            language.text(texts.none).to_owned()
        } else {
            fill(language, texts.asked, [("count", paths.len().to_string())])
        };
        rows.push((label, value));
        let status = |answer: &PathAnswer| {
            answer
                .status
                .map(|status| status.to_string())
                .unwrap_or_default()
        };
        let mut groups: Vec<(String, Vec<&str>)> = Vec::new();
        let mut endings = Vec::new();
        let mut stopped = Vec::new();
        for answer in paths {
            let path = answer.path.as_str();
            match &answer.result {
                PathResult::Found {} => rows.push((
                    path.to_owned(),
                    fill(language, texts.found, [("status", status(answer))]),
                )),
                PathResult::NotFound {} => {
                    let label = fill(language, texts.not_found, [("status", status(answer))]);
                    match groups.iter_mut().find(|(seen, _)| *seen == label) {
                        Some((_, paths)) => paths.push(path),
                        None => groups.push((label, vec![path])),
                    }
                }
                PathResult::RateLimited {} => endings.push((
                    path.to_owned(),
                    fill(
                        language,
                        "exposedFiles.rateLimited",
                        [("status", status(answer))],
                    ),
                )),
                PathResult::Failed { key } => endings.push((
                    path.to_owned(),
                    fill(
                        language,
                        "exposedFiles.failed",
                        [("reason", language.text(key).to_owned())],
                    ),
                )),
                PathResult::Stopped {} => stopped.push(path),
            }
        }
        rows.extend(
            groups
                .into_iter()
                .map(|(label, paths)| (label, paths.join(", "))),
        );
        rows.extend(endings);
        if !stopped.is_empty() {
            rows.push((
                language.text(texts.stopped).to_owned(),
                fill(
                    language,
                    "exposedFiles.pathsStoppedText",
                    [("paths", stopped.join(", "))],
                ),
            ));
        }
        if *more {
            rows.push((
                language.text(texts.more).to_owned(),
                fill(
                    language,
                    texts.more_text,
                    [("count", probe.max().to_string())],
                ),
            ));
        }
    }
}

impl ListRef<'_> {
    fn push_rows(self, language: Language, rows: &mut Vec<(String, String)>) {
        let base = self.base;
        let status = |answer: &FileAnswer| answer.status.map(|s| s.to_string()).unwrap_or_default();
        rows.push((
            language.text("exposedFiles.missingPage").to_owned(),
            self.missing_page_text(language),
        ));
        if !self.own.is_empty() {
            rows.push((
                language.text("exposedFiles.own").to_owned(),
                fill(
                    language,
                    "exposedFiles.ownAsked",
                    [("count", self.own.len().to_string())],
                ),
            ));
        }
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        let mut ending = None;
        for answer in self.answers {
            let path = format!("{base}{}", answer.path);
            match &answer.result {
                FileResult::Found {} => {
                    let value = match listed(&answer.path) {
                        Some(file) => fill(
                            language,
                            "exposedFiles.found",
                            [
                                ("what", language.text(file.kind.found_key()).to_owned()),
                                ("status", status(answer)),
                            ],
                        ),
                        None => fill(
                            language,
                            "exposedFiles.ownFound",
                            [("status", status(answer))],
                        ),
                    };
                    rows.push((path, value));
                }
                FileResult::NotFound {} => {
                    // A 2xx answer that is not the file, such as a page shown for
                    // every address, answered, so "not downloadable" would be wrong.
                    let key = if answer.status.is_some_and(|s| (200..300).contains(&s)) {
                        "exposedFiles.answered"
                    } else {
                        "exposedFiles.notFound"
                    };
                    let label = fill(language, key, [("status", status(answer))]);
                    match groups.iter_mut().find(|(seen, _)| *seen == label) {
                        Some((_, paths)) => paths.push(path),
                        None => groups.push((label, vec![path])),
                    }
                }
                FileResult::RateLimited {} => {
                    let value = fill(
                        language,
                        "exposedFiles.rateLimited",
                        [("status", status(answer))],
                    );
                    ending = Some((path, value));
                }
                FileResult::Failed { key } => {
                    let value = fill(
                        language,
                        "exposedFiles.failed",
                        [("reason", language.text(key).to_owned())],
                    );
                    ending = Some((path, value));
                }
            }
        }
        rows.extend(
            groups
                .into_iter()
                .map(|(label, paths)| (label, paths.join(", "))),
        );
        rows.extend(ending);
        if self.answers.len() < self.len() {
            let rate_limited = match self.answers.last() {
                Some(last) => last.result == FileResult::RateLimited {},
                None => self.missing_page.result == PageResult::RateLimited {},
            };
            let key = if rate_limited {
                "exposedFiles.restRateLimited"
            } else {
                "exposedFiles.restFailed"
            };
            let paths: Vec<_> = self
                .paths()
                .skip(self.answers.len())
                .map(|path| format!("{base}{path}"))
                .collect();
            rows.push((
                language.text("exposedFiles.rest").to_owned(),
                fill(language, key, [("paths", paths.join(", "))]),
            ));
        }
    }

    /// What the missing page showed, as the value of its row.
    fn missing_page_text(self, language: Language) -> String {
        let page = self.missing_page;
        let path = ("path", format!("{}{MISSING_PAGE}", self.base));
        let status = (
            "status",
            page.status.map(|s| s.to_string()).unwrap_or_default(),
        );
        match &page.result {
            PageResult::Debug { page } => fill(
                language,
                "exposedFiles.missingPageDebug",
                [path, status, ("what", language.text(page.key()).to_owned())],
            ),
            PageResult::ServerVersion { server } => fill(
                language,
                "exposedFiles.missingPageVersion",
                [
                    path,
                    status,
                    ("server", language.text(server.key()).to_owned()),
                ],
            ),
            PageResult::Other {} if page.status.is_some_and(|s| (200..300).contains(&s)) => {
                fill(language, "exposedFiles.missingPageAnswered", [path, status])
            }
            PageResult::Other {} => fill(language, "exposedFiles.missingPageOther", [path, status]),
            PageResult::RateLimited {} => fill(language, "exposedFiles.rateLimited", [status]),
            PageResult::Failed { key } => fill(
                language,
                "exposedFiles.failed",
                [("reason", language.text(key).to_owned())],
            ),
        }
    }
}
