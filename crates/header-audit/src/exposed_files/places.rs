//! Which places a scan has asked, so each origin, folder and path is asked once.

use super::{
    MAX_FOLDERS,
    answers::{ExposedFiles, Folder, List, first_folder},
    kinds::FILES,
    own::OwnPaths,
    page_paths::{Chosen, PageFiles, PagePaths, PageProbe, PathAnswer, PathResult},
};
use crate::scan::Step;
use reqwest::Url;

/// The answers of one scan, so each origin and each folder is asked once. A later
/// address of the same origin or folder reuses them.
pub(crate) struct Lists<F, G> {
    /// Asks the missing page, the files and the given paths of the user under a
    /// base address, such as https://shop.test or https://shop.test/app, and
    /// calls the last argument after each request.
    ask: F,
    /// Asks paths of one kind taken from a page under an origin, in order, as
    /// [`ask_page_paths`] does.
    ask_paths: G,
    /// Asked at each origin, never in a folder.
    own: OwnPaths,
    origins: Vec<(String, List)>,
    folders: Vec<(String, String, List)>,
    /// The paths taken from pages and asked, with their kind and origin.
    page_paths: Vec<(PageProbe, String, PathAnswer)>,
}

impl<F, G> Lists<F, G>
where
    F: FnMut(&str, &[String], &mut dyn FnMut()) -> List,
    G: FnMut(PageProbe, &str, &[String], &mut dyn FnMut()) -> Vec<PathAnswer>,
{
    pub(crate) const fn new(ask: F, ask_paths: G, own: OwnPaths) -> Self {
        Self {
            ask,
            ask_paths,
            own,
            origins: Vec::new(),
            folders: Vec::new(),
            page_paths: Vec::new(),
        }
    }

    /// Whether a 429 or a failed request ended a list of the origin or of one of
    /// its folders, or a path taken from one of its pages.
    fn ended(&self, origin: &str) -> bool {
        self.origins
            .iter()
            .any(|(seen, list)| seen == origin && list.ended())
            || self
                .folders
                .iter()
                .any(|(of, _, list)| of == origin && list.ended())
            || self
                .page_paths
                .iter()
                .any(|(_, of, answer)| of == origin && answer.result.ends())
    }

    /// The answers for the address an audit ended on: its origin, the first
    /// folder of its address, then the folders its page loads files from and the
    /// maps of its scripts. A folder or path asked before keeps its answers. Once
    /// a request to the origin ended, nothing new is asked. `step` hears each
    /// place asked and each request.
    pub(crate) fn for_address(
        &mut self,
        target: &Url,
        page: &PageFiles,
        step: &mut dyn FnMut(Step),
    ) -> ExposedFiles {
        let origin = target.origin().ascii_serialization();
        let root = match self.origins.iter().find(|(seen, _)| *seen == origin) {
            Some((_, list)) => list.clone(),
            None => {
                let own = self.own.as_slice();
                let total = 1 + FILES.len() + own.len();
                let list = counted(
                    step,
                    |sent| Step::ExposedFiles {
                        place: origin.clone(),
                        sent,
                        total,
                    },
                    |sent| (self.ask)(&origin, own, sent),
                );
                self.origins.push((origin.clone(), list.clone()));
                list
            }
        };
        let folder = first_folder(target).map(|path| {
            let asked = |path: String, list: List| Folder::Asked {
                path,
                missing_page: list.missing_page,
                answers: list.answers,
            };
            let seen: Vec<_> = self
                .folders
                .iter()
                .filter(|(of, _, _)| *of == origin)
                .map(|(_, folder, list)| (folder, list))
                .collect();
            if let Some((_, list)) = seen.iter().find(|(folder, _)| **folder == path) {
                return asked(path, (*list).clone());
            }
            let count = seen.len();
            if self.ended(&origin) {
                return Folder::Stopped { path };
            }
            if count >= MAX_FOLDERS {
                return Folder::OverLimit { path };
            }
            let base = format!("{origin}{}", path.trim_end_matches('/'));
            let list = counted(
                step,
                |sent| Step::ExposedFiles {
                    place: format!("{origin}{path}"),
                    sent,
                    total: 1 + FILES.len(),
                },
                |sent| (self.ask)(&base, &[], sent),
            );
            self.folders
                .push((origin.clone(), path.clone(), list.clone()));
            asked(path, list)
        });
        let (listings, source_maps) = match page {
            PageFiles::NotRead => (PagePaths::PageNotRead {}, PagePaths::PageNotRead {}),
            PageFiles::Read { folders, maps } => (
                self.paths_for(PageProbe::Listing, &origin, folders, step),
                self.paths_for(PageProbe::SourceMap, &origin, maps, step),
            ),
        };
        ExposedFiles {
            origin,
            missing_page: root.missing_page,
            answers: root.answers,
            own_paths: (!self.own.is_empty()).then(|| self.own.as_slice().to_vec()),
            folder,
            listings,
            source_maps,
        }
    }

    /// The paths of one kind taken from the page. A path asked before keeps its
    /// answer, the others are asked together unless a request to the origin
    /// ended. A path without an answer is recorded as stopped.
    fn paths_for(
        &mut self,
        probe: PageProbe,
        origin: &str,
        chosen: &Chosen,
        step: &mut dyn FnMut(Step),
    ) -> PagePaths {
        let known = |seen: &[(PageProbe, String, PathAnswer)], path: &str| {
            seen.iter()
                .find(|(kind, of, answer)| *kind == probe && of == origin && answer.path == path)
                .map(|(_, _, answer)| answer.clone())
        };
        let new: Vec<String> = chosen
            .paths
            .iter()
            .filter(|path| known(&self.page_paths, path).is_none())
            .cloned()
            .collect();
        if !new.is_empty() && !self.ended(origin) {
            let total = new.len();
            let answers = counted(
                step,
                |sent| probe.step(sent, total),
                |sent| (self.ask_paths)(probe, origin, &new, sent),
            );
            for answer in answers {
                if new.contains(&answer.path)
                    && answer.result != (PathResult::Stopped {})
                    && known(&self.page_paths, &answer.path).is_none()
                {
                    self.page_paths.push((probe, origin.to_owned(), answer));
                }
            }
        }
        let paths = chosen
            .paths
            .iter()
            .map(|path| {
                known(&self.page_paths, path).unwrap_or_else(|| PathAnswer {
                    path: path.clone(),
                    status: None,
                    result: PathResult::Stopped {},
                })
            })
            .collect();
        PagePaths::Asked {
            paths,
            more: chosen.more,
        }
    }
}

/// Runs `ask` with a count of the requests it sends, telling `step` before the
/// first and after each, so a long list shows how far it is.
fn counted<T>(
    step: &mut dyn FnMut(Step),
    at: impl Fn(usize) -> Step,
    ask: impl FnOnce(&mut dyn FnMut()) -> T,
) -> T {
    step(at(0));
    let mut sent = 0;
    ask(&mut || {
        sent += 1;
        step(at(sent));
    })
}
