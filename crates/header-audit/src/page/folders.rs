//! The folders of the site the page loads files from, for the folder listing
//! check of exposed files. Kept in memory only and never saved: the report keeps
//! the folders asked, with their answers.

use super::ResourceKind;
use crate::exposed_files::MAX_LISTING_PATH_BYTES;
use reqwest::Url;

/// The most different folders kept from one page. A page with more still says so.
const MAX_PAGE_FOLDERS: usize = 64;

/// The kinds of files in the order folders are chosen: one folder of each kind
/// before a second of any. Forms send, they load nothing.
const KIND_ORDER: [ResourceKind; 6] = [
    ResourceKind::Script,
    ResourceKind::Style,
    ResourceKind::Image,
    ResourceKind::Media,
    ResourceKind::Frame,
    ResourceKind::Object,
];

/// One bit for each kind in [`KIND_ORDER`], none for a form.
fn kind_bit(kind: ResourceKind) -> Option<u8> {
    KIND_ORDER
        .iter()
        .position(|seen| *seen == kind)
        .map(|at| 1 << at)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Folders {
    /// Each folder once, in page order, with a bit for each kind of file loaded
    /// from it.
    seen: Vec<(String, u8)>,
    /// A folder was left out: past the [`MAX_PAGE_FOLDERS`] kept, or longer than
    /// an address may be.
    left_out: bool,
}

impl Folders {
    /// Notes the folder of a file the page loads from its own origin, such as
    /// /assets/js/ for /assets/js/app.js. The root is the home page, not a folder
    /// of files.
    pub(crate) fn record(&mut self, kind: ResourceKind, url: &Url, page: &Url) {
        let Some(bit) = kind_bit(kind) else {
            return;
        };
        if url.origin() != page.origin() {
            return;
        }
        let path = url.path();
        let Some(end) = path.rfind('/') else {
            return;
        };
        let folder = &path[..=end];
        if folder == "/" {
            return;
        }
        if folder.len() > MAX_LISTING_PATH_BYTES {
            self.left_out = true;
            return;
        }
        if let Some((_, kinds)) = self.seen.iter_mut().find(|(seen, _)| seen == folder) {
            *kinds |= bit;
        } else if self.seen.len() < MAX_PAGE_FOLDERS {
            self.seen.push((folder.to_owned(), bit));
        } else {
            self.left_out = true;
        }
    }

    /// At most `max` folders, taking turns by kind of file in [`KIND_ORDER`], and
    /// whether the page loads files from any other. Images and uploads usually sit
    /// below the scripts and styles of the head, so page order alone would leave
    /// them out.
    pub(crate) fn chosen(&self, max: usize) -> (Vec<String>, bool) {
        let mut taken = vec![false; self.seen.len()];
        let mut chosen = Vec::new();
        'rounds: loop {
            let mut found = false;
            for bit in (0..KIND_ORDER.len()).map(|at| 1u8 << at) {
                if chosen.len() == max {
                    break 'rounds;
                }
                let next = self
                    .seen
                    .iter()
                    .zip(&mut taken)
                    .find(|((_, kinds), is_taken)| !**is_taken && kinds & bit != 0);
                if let Some(((folder, _), is_taken)) = next {
                    *is_taken = true;
                    chosen.push(folder.clone());
                    found = true;
                }
            }
            if !found {
                break;
            }
        }
        let more = self.left_out || chosen.len() < self.seen.len();
        (chosen, more)
    }
}

#[cfg(test)]
mod tests {
    use super::{Folders, MAX_PAGE_FOLDERS};
    use crate::http_entry::MAX_ADDRESS_BYTES;
    use crate::page::ResourceKind::{self, *};
    use reqwest::Url;

    const PAGE: &str = "https://shop.test/products/page";

    fn folders(files: &[(ResourceKind, &str)]) -> Folders {
        let page = Url::parse(PAGE).unwrap();
        let mut folders = Folders::default();
        for (kind, address) in files {
            folders.record(*kind, &page.join(address).unwrap(), &page);
        }
        folders
    }

    #[test]
    fn keeps_folders_of_files_from_the_origin_of_the_page() {
        let found = folders(&[
            (Script, "/assets/js/app.js?v=2#x"),
            (Script, "https://cdn.test/lib/x.js"),
            (Script, "http://shop.test/http/x.js"),
            (Script, "https://shop.test:8443/port/x.js"),
            (Style, "/favicon-and-styles.css"),
            (Form, "/forms/send"),
            (Image, "img/a.png"),
            (Image, "/a/./b/../c/d.png"),
            (Script, "/assets/js/other.js"),
        ]);
        assert_eq!(
            found.chosen(5),
            (
                vec![
                    "/assets/js/".to_owned(),
                    "/products/img/".to_owned(),
                    "/a/c/".to_owned(),
                ],
                false
            )
        );
    }

    #[test]
    fn takes_turns_by_kind_of_file() {
        let found = folders(&[
            (Style, "/css/1/a.css"),
            (Style, "/css/2/a.css"),
            (Script, "/js/1/a.js"),
            (Script, "/js/2/a.js"),
            (Script, "/js/3/a.js"),
            (Script, "/shared/a.js"),
            (Image, "/shared/a.png"),
            (Image, "/uploads/2026/12/a.png"),
            (Media, "/video/a.mp4"),
            (Frame, "/frames/a.html"),
            (Object, "/objects/a.pdf"),
        ]);
        // The shared folder holds a script and an image. Taken for images in the
        // first round, it is not taken again for scripts.
        assert_eq!(
            found.chosen(8),
            (
                vec![
                    "/js/1/".to_owned(),
                    "/css/1/".to_owned(),
                    "/shared/".to_owned(),
                    "/video/".to_owned(),
                    "/frames/".to_owned(),
                    "/objects/".to_owned(),
                    "/js/2/".to_owned(),
                    "/css/2/".to_owned(),
                ],
                true
            )
        );
        let (five, more) = found.chosen(5);
        assert_eq!(five.len(), 5);
        assert!(more);
        assert_eq!(found.chosen(20).0.len(), 10);
        assert!(!found.chosen(20).1);
    }

    #[test]
    fn says_when_a_folder_was_left_out() {
        assert_eq!(folders(&[]).chosen(5), (Vec::new(), false));
        let long = format!("/{}/a.js", "x".repeat(MAX_ADDRESS_BYTES));
        assert_eq!(folders(&[(Script, &long)]).chosen(5), (Vec::new(), true));
        let many: Vec<_> = (0..=MAX_PAGE_FOLDERS)
            .map(|at| (Image, format!("/{at}/a.png")))
            .collect();
        let many: Vec<_> = many
            .iter()
            .map(|(kind, path)| (*kind, path.as_str()))
            .collect();
        let found = folders(&many);
        assert_eq!(found.seen.len(), MAX_PAGE_FOLDERS);
        assert!(found.chosen(MAX_PAGE_FOLDERS).1);
        // A repeated folder is not a new one, even past the limit.
        let mut repeated = many[..MAX_PAGE_FOLDERS].to_vec();
        repeated.push((Script, "/0/b.js"));
        assert!(!folders(&repeated).chosen(MAX_PAGE_FOLDERS).1);
    }
}
