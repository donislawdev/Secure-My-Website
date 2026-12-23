//! The source maps of the scripts of a page asked whether they can be downloaded.

use super::{client, response, server};
use crate::exposed_files::{
    Lists, MAX_READ_BYTES, MAX_SOURCE_MAPS, OwnPaths, PageFiles, PagePaths, PageProbe, PathAnswer,
    PathResult,
    ask::ask_paths,
    page_paths::{Chosen, source_map},
};
use crate::scan::Step;
use reqwest::Url;

/// The start of a source map as each tool writes it, and a member of a source
/// map in it other than "version".
const MAPS: &[(&str, &str, &str)] = &[
    (
        "webpack",
        r#"{"version":3,"file":"main.4f2a.js","mappings":";;AAAA","sources":["webpack:///./src/index.js"],"sourcesContent":["console.log(1)"],"names":[],"sourceRoot":""}"#,
        r#""mappings":";;AAAA","sources":["webpack:///./src/index.js"],"sourcesContent":["console.log(1)"],"names":[],"sourceRoot":"""#,
    ),
    (
        "esbuild",
        "{\n  \"version\": 3,\n  \"sources\": [\"../src/app.ts\"],\n  \"sourcesContent\": [\"export {}\\n\"],\n  \"mappings\": \"AAAA\",\n  \"names\": []\n}\n",
        "\"sources\": [\"../src/app.ts\"],\n  \"sourcesContent\": [\"export {}\\n\"],\n  \"mappings\": \"AAAA\",\n  \"names\": []",
    ),
    (
        "Vite and Rollup",
        r#"{"version":3,"file":"index-BdB2.js","sources":["../../src/main.ts"],"sourcesContent":["let a = 1"],"names":["a"],"mappings":"AAAA,IAAIA"}"#,
        r#""sources":["../../src/main.ts"],"sourcesContent":["let a = 1"],"names":["a"],"mappings":"AAAA,IAAIA""#,
    ),
    (
        "an index map",
        r#"{"version":3,"file":"app.js","sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["a.js"],"mappings":"AAAA"}}]}"#,
        r#""sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["a.js"],"mappings":"AAAA"}}]"#,
    ),
    (
        "version last",
        r#"{"sources":["a.js"],"mappings":"AAAA","version":3}"#,
        r#""sources":["a.js"],"mappings":"AAAA","#,
    ),
];

#[test]
fn a_source_map_is_known_by_its_version_and_a_member_of_a_map() {
    for (tool, map, members) in MAPS {
        assert!(source_map(map.as_bytes()), "{tool}");
        // Browsers skip a first line that starts with )]}', and a byte order mark
        // is no part of the JSON.
        for prefix in [")]}'\n", ")]}'garbage\r\n", "\u{feff}", "  \n"] {
            assert!(
                source_map(format!("{prefix}{map}").as_bytes()),
                "{tool} {prefix:?}"
            );
        }
        // Canary: without the other members the same JSON is no map, so they,
        // not "version" alone, are what is recognized.
        let bare = map.replacen(members, "", 1);
        assert!(!source_map(bare.as_bytes()), "{tool} {bare}");
        let version_4 = map.replacen("\"version\":3", "\"version\":4", 1).replacen(
            "\"version\": 3",
            "\"version\": 4",
            1,
        );
        assert_ne!(&version_4, map);
        assert!(!source_map(version_4.as_bytes()), "{tool}");
    }
    // JSON does not tell 3 from 3.0, and neither does a browser.
    assert!(source_map(br#"{"version":3.0,"mappings":""}"#));
    for (what, body) in [
        (
            "a package file",
            r#"{"name":"shop","version":"3","sources":[]}"#,
        ),
        (
            "a version that is text",
            r#"{"version":"3","mappings":"AAAA"}"#,
        ),
        ("version 2", r#"{"version":2,"mappings":"AAAA"}"#),
        (
            "a version and nothing of a map",
            r#"{"version":3,"name":"x","file":"a.js"}"#,
        ),
        (
            "a member of a map one level down",
            r#"{"version":3,"data":{"mappings":"AAAA"}}"#,
        ),
        ("a list", r#"[{"version":3,"mappings":"AAAA"}]"#),
        (
            "the page of a single page app",
            "<!doctype html><html><head><title>Shop</title>",
        ),
        (
            "JavaScript",
            "!function(){var a=1}();\n//# sourceMappingURL=app.js.map",
        ),
        (
            "the prefix without the end of its line",
            r#")]}'{"version":3,"mappings":"AAAA"}"#,
        ),
        (
            "the prefix after a space",
            r#" )]}'
{"version":3,"mappings":"AAAA"}"#,
        ),
        ("an empty answer", ""),
    ] {
        assert!(!source_map(body.as_bytes()), "{what}");
    }
}

#[test]
fn a_map_cut_after_its_members_is_still_a_map() {
    // Generators often write "mappings" after the whole source code, so the first
    // 8 KB may end in the middle of "sourcesContent".
    let start = r#"{"version":3,"sources":["src/app.ts"],"sourcesContent":[""#;
    let mut body = start.as_bytes().to_vec();
    body.resize(MAX_READ_BYTES, b'a');
    assert!(source_map(&body));
    // Before any member of a map, a cut answer is no map.
    let mut early = br#"{"version":3,"file":""#.to_vec();
    early.resize(MAX_READ_BYTES, b'a');
    assert!(!source_map(&early));
}

fn map_body(_: &str) -> Vec<u8> {
    br#"{"version":3,"sources":["../src/app.ts"],"mappings":"AAAA"}"#.to_vec()
}

#[test]
fn each_map_is_asked_once_in_order_and_only_a_map_counts() {
    let (origin, asked) = server(|path| match path {
        "/assets/app.js.map" => response(
            "200 OK",
            "Content-Type: application/json\r\n",
            &map_body(path),
        ),
        // Many servers send maps without a type of their own.
        "/assets/plain.js.map" => response(
            "200 OK",
            "Content-Type: application/octet-stream\r\n",
            &map_body(path),
        ),
        // A single page app answers every address with its page.
        "/assets/spa.js.map" => response(
            "200 OK",
            "Content-Type: text/html\r\n",
            b"<!doctype html><title>Shop</title>",
        ),
        "/assets/moved.js.map" => response("302 Found", "Location: /assets/app.js.map\r\n", b""),
        "/assets/late.js.map" => {
            let mut body = vec![b' '; MAX_READ_BYTES];
            body.extend_from_slice(&map_body(path));
            response("200 OK", "", &body)
        }
        _ => response("404 Not Found", "", b"missing"),
    });
    let maps = [
        "/assets/app.js.map",
        "/assets/plain.js.map",
        "/assets/spa.js.map",
        "/assets/moved.js.map",
        "/assets/late.js.map",
        "/assets/gone.js.map",
    ]
    .map(str::to_owned)
    .to_vec();
    let mut sent = 0;
    let answers = ask_paths(
        &client(),
        PageProbe::SourceMap,
        &origin,
        &maps,
        super::ONE_BY_ONE,
        &mut || {
            sent += 1;
        },
    );
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), maps);
    assert_eq!(sent, maps.len());
    let answer = |path: &str, status, result| PathAnswer {
        path: path.into(),
        status: Some(status),
        result,
    };
    let not = || PathResult::NotFound {};
    assert_eq!(
        answers,
        [
            answer("/assets/app.js.map", 200, PathResult::Found {}),
            answer("/assets/plain.js.map", 200, PathResult::Found {}),
            answer("/assets/spa.js.map", 200, not()),
            answer("/assets/moved.js.map", 302, not()),
            answer("/assets/late.js.map", 200, not()),
            answer("/assets/gone.js.map", 404, not()),
        ]
    );
    let asked = PagePaths::Asked {
        paths: answers[..MAX_SOURCE_MAPS].to_vec(),
        more: true,
    };
    assert!(asked.valid(PageProbe::SourceMap));
    assert!(!asked.clean());
    // A map is no folder, and a folder no map.
    assert!(!asked.valid(PageProbe::Listing));
    let too_many = PagePaths::Asked {
        paths: answers,
        more: true,
    };
    assert!(!too_many.valid(PageProbe::SourceMap));
}

fn page(folders: &[&str], maps: &[&str]) -> PageFiles {
    let chosen = |paths: &[&str]| Chosen {
        paths: paths.iter().map(|path| (*path).to_owned()).collect(),
        more: false,
    };
    PageFiles::Read {
        folders: chosen(folders),
        maps: chosen(maps),
    }
}

#[test]
fn maps_are_asked_after_the_folders_and_not_after_the_site_slowed() {
    let mut lists = Lists::new(
        |_: &str, _: &[String], _: &mut dyn FnMut()| super::clean(),
        |probe: PageProbe, _: &str, paths: &[String], sent: &mut dyn FnMut()| {
            paths
                .iter()
                .map(|path| {
                    sent();
                    let (status, result) = match (probe, path.as_str()) {
                        (PageProbe::Listing, "/slow/") => (429, PathResult::RateLimited {}),
                        (PageProbe::SourceMap, "/a.js.map") => (200, PathResult::Found {}),
                        _ => (404, PathResult::NotFound {}),
                    };
                    PathAnswer {
                        path: path.clone(),
                        status: Some(status),
                        result,
                    }
                })
                .collect()
        },
        OwnPaths::default(),
    );
    let mut steps = Vec::new();
    let files = lists.for_address(
        &Url::parse("https://shop.test/").unwrap(),
        &page(&["/assets/"], &["/a.js.map", "/b.js.map"]),
        &mut |step| {
            if !matches!(step, Step::ExposedFiles { .. }) {
                steps.push(step);
            }
        },
    );
    assert!(files.valid(), "{files:?}");
    assert_eq!(
        steps,
        [
            Step::Listings { sent: 0, total: 1 },
            Step::Listings { sent: 1, total: 1 },
            Step::SourceMaps { sent: 0, total: 2 },
            Step::SourceMaps { sent: 1, total: 2 },
            Step::SourceMaps { sent: 2, total: 2 },
        ]
    );
    assert_eq!(files.source_maps.answers()[0].result, PathResult::Found {});
    // The same map of another page of the site keeps its answer.
    let again = lists.for_address(
        &Url::parse("https://shop.test/other").unwrap(),
        &page(&[], &["/a.js.map"]),
        &mut |step| panic!("{step:?}"),
    );
    assert_eq!(
        again.source_maps.answers(),
        &files.source_maps.answers()[..1]
    );
    // A 429 from a folder ends the requests to the site, so no map is asked.
    let slowed = lists.for_address(
        &Url::parse("https://late.test/").unwrap(),
        &page(&["/slow/"], &["/c.js.map"]),
        &mut |step| {
            assert!(!matches!(step, Step::SourceMaps { .. }), "{step:?}");
        },
    );
    assert!(slowed.valid(), "{slowed:?}");
    assert_eq!(
        slowed.source_maps,
        PagePaths::Asked {
            paths: vec![PathAnswer {
                path: "/c.js.map".into(),
                status: None,
                result: PathResult::Stopped {},
            }],
            more: false,
        }
    );
    assert_eq!(
        crate::rules::exposed_files::outcome(&files),
        (crate::Status::Review, "detail.exposedFilesSourceMap")
    );
}

#[test]
fn rows_name_each_map_that_can_be_downloaded_and_group_the_rest() {
    let paths = vec![
        PathAnswer {
            path: "/assets/app.js.map".into(),
            status: Some(200),
            result: PathResult::Found {},
        },
        PathAnswer {
            path: "/assets/vendor.js.map".into(),
            status: Some(404),
            result: PathResult::NotFound {},
        },
        PathAnswer {
            path: "/assets/chunk.js.map".into(),
            status: Some(404),
            result: PathResult::NotFound {},
        },
        PathAnswer {
            path: "/assets/late.js.map".into(),
            status: None,
            result: PathResult::Stopped {},
        },
    ];
    let en = crate::text::Language::En;
    let mut rows = Vec::new();
    PagePaths::Asked { paths, more: true }.push_rows(PageProbe::SourceMap, en, &mut rows);
    assert_eq!(
        rows,
        [
            ("Source maps", "Scripts the page loads from this site: 4"),
            (
                "/assets/app.js.map",
                "Source map can be downloaded (HTTP 200)"
            ),
            (
                "No source map (HTTP 404)",
                "/assets/vendor.js.map, /assets/chunk.js.map"
            ),
            (
                "Source maps not checked",
                "/assets/late.js.map, because the site asked to slow down or stopped answering."
            ),
            (
                "Other scripts",
                "Not checked: the page also loads other scripts from this site, and each \
                 address checks at most 5"
            ),
        ]
        .map(|(label, value)| (label.to_owned(), value.to_owned()))
    );
    for language in [en, crate::text::Language::Pl] {
        for paths in [
            PagePaths::PageNotRead {},
            PagePaths::Asked {
                paths: Vec::new(),
                more: false,
            },
        ] {
            let mut rows = Vec::new();
            paths.push_rows(PageProbe::SourceMap, language, &mut rows);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, language.text("exposedFiles.sourceMaps"));
            assert!(!rows[0].1.contains('{'), "{rows:?}");
        }
    }
    assert_eq!(MAX_SOURCE_MAPS, 5);
}
