//! The source maps of the scripts the page loads from its own origin, for the
//! exposed files check. Kept in memory only and never saved: the report keeps
//! the maps asked, with their answers.
//!
//! The map of a script is guessed as its path with .map added, the name webpack,
//! esbuild and Vite give it, also when the script has no comment that links it.

use super::ResourceKind;
use crate::exposed_files::MAX_PAGE_PATH_BYTES;
use reqwest::Url;

/// The most different maps kept from one page. A page with more still says so.
const MAX_PAGE_MAPS: usize = 64;

/// The endings of the name of a script file whose map is named after it.
const SCRIPT_ENDINGS: [&[u8]; 3] = [b".js", b".mjs", b".cjs"];

/// Whether the last segment of a path names a script file, such as app.js or
/// APP.MJS, with a name before the ending.
pub(crate) fn script_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default().as_bytes();
    SCRIPT_ENDINGS.iter().any(|ending| {
        name.len() > ending.len() && name[name.len() - ending.len()..].eq_ignore_ascii_case(ending)
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceMaps {
    /// The path of each map once, in page order.
    seen: Vec<String>,
    /// A map was left out: past the [`MAX_PAGE_MAPS`] kept, or longer than an
    /// address may be.
    left_out: bool,
}

impl SourceMaps {
    /// Notes the map of a script the page loads from its own origin, such as
    /// /assets/app.js.map for /assets/app.js?v=2. A script without a file name
    /// that ends in .js, .mjs or .cjs has no map name to guess.
    pub(crate) fn record(&mut self, kind: ResourceKind, url: &Url, page: &Url) {
        if kind != ResourceKind::Script || url.origin() != page.origin() {
            return;
        }
        let path = url.path();
        if !script_file(path) {
            return;
        }
        let map = format!("{path}.map");
        if map.len() > MAX_PAGE_PATH_BYTES {
            self.left_out = true;
        } else if !self.seen.contains(&map) {
            if self.seen.len() < MAX_PAGE_MAPS {
                self.seen.push(map);
            } else {
                self.left_out = true;
            }
        }
    }

    /// The first `max` maps in page order, and whether the page has more.
    pub(crate) fn chosen(&self, max: usize) -> (Vec<String>, bool) {
        let chosen = self.seen.iter().take(max).cloned().collect();
        (chosen, self.left_out || self.seen.len() > max)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_PAGE_MAPS, SourceMaps, script_file};
    use crate::http_entry::MAX_ADDRESS_BYTES;
    use crate::page::ResourceKind::{self, *};
    use reqwest::Url;

    const PAGE: &str = "https://shop.test/products/page";

    fn maps(files: &[(ResourceKind, &str)]) -> SourceMaps {
        let page = Url::parse(PAGE).unwrap();
        let mut maps = SourceMaps::default();
        for (kind, address) in files {
            maps.record(*kind, &page.join(address).unwrap(), &page);
        }
        maps
    }

    #[test]
    fn names_the_map_of_each_script_of_the_origin_of_the_page() {
        let found = maps(&[
            (Script, "/assets/index-4f2a.js?v=2#x"),
            (Script, "https://cdn.test/lib/x.js"),
            (Script, "http://shop.test/http/x.js"),
            (Script, "https://shop.test:8443/port/x.js"),
            (Style, "/assets/site.css"),
            (Image, "/img/a.js"),
            (Script, "/script?id=5"),
            (Script, "/scripts/"),
            (Script, "/.js"),
            (Script, "js/module.MJS"),
            (Script, "/a/./b/../c/old.cjs"),
            (Script, "/assets/index-4f2a.js?v=3"),
            (Script, "/caf%C3%A9/é.js"),
        ]);
        assert_eq!(
            found.chosen(10),
            (
                vec![
                    "/assets/index-4f2a.js.map".to_owned(),
                    "/products/js/module.MJS.map".to_owned(),
                    "/a/c/old.cjs.map".to_owned(),
                    "/caf%C3%A9/%C3%A9.js.map".to_owned(),
                ],
                false
            )
        );
    }

    #[test]
    fn takes_the_first_in_page_order_and_says_when_there_are_more() {
        let files: Vec<_> = (0..7).map(|at| (Script, format!("/js/{at}.js"))).collect();
        let files: Vec<_> = files
            .iter()
            .map(|(kind, path)| (*kind, path.as_str()))
            .collect();
        let found = maps(&files);
        let (five, more) = found.chosen(5);
        assert_eq!(five.first().map(String::as_str), Some("/js/0.js.map"));
        assert_eq!(five.last().map(String::as_str), Some("/js/4.js.map"));
        assert!(more);
        assert_eq!(found.chosen(7).0.len(), 7);
        assert!(!found.chosen(7).1);
        assert_eq!(maps(&[]).chosen(5), (Vec::new(), false));
    }

    #[test]
    fn says_when_a_map_was_left_out() {
        // Room for the script but not for .map after it.
        let long = format!("/{}.js", "x".repeat(MAX_ADDRESS_BYTES - 4));
        assert_eq!(maps(&[(Script, &long)]).chosen(5), (Vec::new(), true));
        let many: Vec<_> = (0..=MAX_PAGE_MAPS)
            .map(|at| (Script, format!("/{at}.js")))
            .collect();
        let many: Vec<_> = many
            .iter()
            .map(|(kind, path)| (*kind, path.as_str()))
            .collect();
        let found = maps(&many);
        assert_eq!(found.seen.len(), MAX_PAGE_MAPS);
        assert!(found.chosen(MAX_PAGE_MAPS).1);
        // A repeated script is not a new one, even past the limit.
        let mut repeated = many[..MAX_PAGE_MAPS].to_vec();
        repeated.push((Script, "/0.js?again"));
        assert!(!maps(&repeated).chosen(MAX_PAGE_MAPS).1);
    }

    #[test]
    fn a_script_file_has_a_name_before_its_ending() {
        for path in ["/a.js", "/x/b.MJS", "/c.cjs", "/d.min.js"] {
            assert!(script_file(path), "{path}");
        }
        for path in [
            "/.js",
            "/js",
            "/a.json",
            "/a.js/",
            "/a.jsx",
            "/a.ts",
            "",
            "/a.js.map",
        ] {
            assert!(!script_file(path), "{path}");
        }
    }
}
