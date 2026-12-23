//! The pages suggested for a scan, out of the ones that were found.

use super::FoundPage;
use crate::scan;
use reqwest::Url;
use std::collections::HashMap;

/// Endings of files that people download or look at, not pages of a site.
const FILE_ENDINGS: [&str; 46] = [
    "7z", "apk", "atom", "avi", "avif", "bmp", "css", "csv", "deb", "dmg", "doc", "docx", "epub",
    "exe", "gif", "gz", "ico", "ics", "iso", "jpeg", "jpg", "js", "json", "mov", "mp3", "mp4",
    "msi", "ods", "odt", "ogg", "pdf", "pkg", "png", "ppt", "pptx", "rar", "rpm", "rss", "svg",
    "tar", "txt", "webm", "webp", "xls", "xlsx", "zip",
];
/// Words of addresses that end a session or a subscription, wherever they stand.
const ENDS: [&str; 6] = [
    "logout",
    "logoff",
    "signout",
    "signoff",
    "unsubscribe",
    "wyloguj",
];
/// Parts of a path that name a change, such as in `/items/5/delete`.
const CHANGES: [&str; 3] = ["delete", "destroy", "remove"];

/// Whether a link should wait for a person to choose it. Nobody promised that what a link
/// opens can be asked for without a second thought, unlike an entry of a sitemap: it can
/// end the session of a token, put something in a basket or download a file.
pub(crate) fn needs_a_choice(url: &Url) -> bool {
    if url.query().is_some() {
        return true;
    }
    let segments = || url.path_segments().into_iter().flatten();
    let ending = segments()
        .next_back()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ending)| ending.to_ascii_lowercase());
    if ending.is_some_and(|ending| FILE_ENDINGS.contains(&ending.as_str())) {
        return true;
    }
    segments().any(|segment| {
        let word: String = segment
            .chars()
            .filter(|c| !matches!(c, '-' | '_'))
            .map(|c| c.to_ascii_lowercase())
            .collect();
        CHANGES.contains(&word.as_str()) || ENDS.iter().any(|end| word.contains(end))
    })
}

/// The suggested sample: the home page first, then for each section its first page
/// of each level, a level per round, until a scan is full. It is a starting point for
/// the user, not a claim about the templates of the site.
pub fn suggest(pages: &[FoundPage]) -> Vec<usize> {
    struct Section {
        /// (level, position of its first page), one entry per level.
        levels: Vec<(usize, usize)>,
    }
    let mut sections: Vec<Section> = Vec::new();
    let mut positions: HashMap<&str, usize> = HashMap::new();
    let candidates = pages
        .iter()
        .enumerate()
        .filter(|(_, page)| !page.only_listed);
    for (index, page) in candidates {
        let at = *positions.entry(page.section.as_str()).or_insert_with(|| {
            sections.push(Section { levels: Vec::new() });
            sections.len() - 1
        });
        let levels = &mut sections[at].levels;
        if !levels.iter().any(|(level, _)| *level == page.level) {
            levels.push((page.level, index));
        }
    }
    for section in &mut sections {
        section.levels.sort_unstable();
    }
    // A stable sort keeps the source order, with home pages first.
    sections.sort_by_key(|section| section.levels.first().is_none_or(|(level, _)| *level != 0));
    let mut picked = Vec::new();
    for round in 0.. {
        let mut any = false;
        for section in &sections {
            if let Some(&(_, index)) = section.levels.get(round) {
                any = true;
                picked.push(index);
                if picked.len() == scan::MAX_SCAN_ADDRESSES {
                    return picked;
                }
            }
        }
        if !any {
            break;
        }
    }
    picked
}

#[cfg(test)]
mod tests {
    use super::{FILE_ENDINGS, needs_a_choice};
    use reqwest::Url;

    #[test]
    fn a_link_that_may_do_something_waits_for_a_choice() {
        assert!(FILE_ENDINGS.is_sorted());
        for (path, waits) in [
            ("/", false),
            ("/login", false),
            ("/blog/how-to-log-in", false),
            ("/about.html", false),
            ("/removed-features", false),
            ("/v1.2/notes", false),
            ("/shop/?add-to-cart=12", true),
            ("/?", true),
            ("/price-list.PDF", true),
            ("/logout", true),
            ("/account/Log-Out", true),
            ("/user/sign_out/now", true),
            ("/logout.php", true),
            ("/items/5/delete", true),
            ("/newsletter/unsubscribe/abc", true),
            ("/pl/wyloguj/teraz", true),
        ] {
            let url = Url::parse("https://shop.test").unwrap().join(path).unwrap();
            assert_eq!(needs_a_choice(&url), waits, "{path}");
        }
    }
}
