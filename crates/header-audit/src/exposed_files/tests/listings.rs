//! Folders of the files of a page asked whether they show a list of their files.

use super::{client, content_type, response, server};
use crate::exposed_files::{
    FILES, Folder, Lists, MAX_LISTING_FOLDERS, OwnPaths, PageFiles, PagePaths, PageProbe,
    PathAnswer, PathResult,
    ask::ask_paths,
    page_paths::{Chosen, folder_listing},
};
use crate::scan::Step;
use reqwest::Url;
use std::cell::RefCell;

/// The start of the list of a folder as each server writes it, and the mark the
/// probe knows it by.
const LISTINGS: &[(&str, &str, &str)] = &[
    (
        "Apache mod_autoindex",
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html>\n <head>\n  \
         <title>Index of /uploads</title>\n </head>\n <body>\n<h1>Index of /uploads</h1>\n",
        "<title>Index of /",
    ),
    (
        "nginx autoindex",
        "<html>\r\n<head><title>Index of /assets/</title></head>\r\n<body>\r\n\
         <h1>Index of /assets/</h1><hr><pre><a href=\"../\">../</a>\r\n",
        "<title>Index of /",
    ),
    (
        "Python http.server",
        "<!DOCTYPE HTML>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>Directory listing for /static/</title>\n</head>\n",
        "<title>Directory listing for /",
    ),
    (
        "Tomcat",
        "<!doctype html><html lang=\"en\"><head>\
         <title>Directory Listing For [/files/]</title>",
        "<title>Directory Listing For [/",
    ),
    (
        "Express serve-index",
        "<!DOCTYPE html>\n<html>\n  <head>\n    <meta charset='utf-8'>\n    \
         <title>listing directory /public/</title>\n",
        "<title>listing directory /",
    ),
    (
        "Jetty",
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>Directory: /docs/</title>\n</head><body>\n\
         <h1 class=\"title\">Directory: /docs/</h1>\n",
        "<h1 class=\"title\">Directory: /",
    ),
    (
        "Go up to 1.22",
        "<pre>\n<a href=\"app.js\">app.js</a>\n</pre>\n",
        "<pre>\n",
    ),
    ("Go, an empty folder", "<pre>\n</pre>\n", "<pre>\n"),
    (
        "Go from 1.23",
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n\
         <pre>\n<a href=\"app.js\">app.js</a>\n</pre>\n",
        "<pre>\n",
    ),
    (
        "Go with a color scheme",
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n<pre>\n\
         <a href=\"app.js\">app.js</a>\n</pre>\n",
        "<pre>\n",
    ),
];

#[test]
fn the_list_of_a_folder_is_known_by_the_mark_its_server_writes() {
    let html = content_type("text/html; charset=utf-8");
    for (server, body, mark) in LISTINGS {
        assert!(folder_listing(body.as_bytes(), &html), "{server}");
        assert!(
            folder_listing(body.as_bytes(), &content_type("TEXT/HTML")),
            "{server}"
        );
        // Every list is served as text/html. The same bytes as text are a file.
        for other in ["text/plain", "application/octet-stream", ""] {
            assert!(
                !folder_listing(body.as_bytes(), &content_type(other)),
                "{server} {other}"
            );
        }
        // Canary: without its mark the same page is no list, so the mark, not
        // something else on the page, is what is recognized.
        let unmarked = body.replacen(mark, "", 1);
        assert!(!folder_listing(unmarked.as_bytes(), &html), "{server}");
    }
    for (page, body) in [
        (
            "a heading without the title",
            "<html><head><title>Recipes</title></head><h1>Index of /recipes</h1>",
        ),
        ("an index without a path", "<title>Index of recipes</title>"),
        (
            "a page about a directory",
            "<title>Directory: /people/</title><h1>Our team</h1>",
        ),
        ("text in a pre", "<pre>\nfn main() {}\n</pre>"),
        (
            "a list that does not start the page",
            "<html><body><pre>\n<a href=\"app.js\">app.js</a>",
        ),
        (
            "the head of Go before other text",
            "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<h1>Shop</h1>",
        ),
        ("an empty page", ""),
    ] {
        assert!(
            !folder_listing(body.as_bytes(), &content_type("text/html")),
            "{page}"
        );
    }
}

/// A list of a folder as nginx writes it, followed by `rows` rows.
fn nginx(path: &str, rows: usize) -> Vec<u8> {
    let mut body = format!(
        "<html>\r\n<head><title>Index of {path}</title></head>\r\n<body>\r\n<h1>Index of {path}</h1><hr><pre>"
    );
    for row in 0..rows {
        body.push_str(&format!(
            "<a href=\"file-{row}.js\">file-{row}.js</a>   15-Dec-2026 10:00   2048\r\n"
        ));
    }
    body.into_bytes()
}

fn html(status: &str, body: &[u8]) -> Vec<u8> {
    response(status, "Content-Type: text/html\r\n", body)
}

fn answer(path: &str, status: Option<u16>, result: PathResult) -> PathAnswer {
    PathAnswer {
        path: path.into(),
        status,
        result,
    }
}

#[test]
fn each_folder_is_asked_once_in_order_and_only_the_start_of_its_answer_counts() {
    let (origin, asked) = server(|path| match path {
        "/open/" => html("200 OK", &nginx("/open/", 3)),
        // The start is read, so a long list is known by its first bytes.
        "/big/" => html("200 OK", &nginx("/big/", 400)),
        "/closed/" => html("403 Forbidden", &nginx("/closed/", 3)),
        "/moved/" => response("301 Moved Permanently", "Location: /open/\r\n", b""),
        "/home/" => html("200 OK", b"<html><head><title>Shop</title></head></html>"),
        "/late/" => {
            let mut body = vec![b' '; super::MAX_READ_BYTES];
            body.extend_from_slice(&nginx("/late/", 1));
            html("200 OK", &body)
        }
        _ => html("404 Not Found", b"missing"),
    });
    let folders = ["/open/", "/big/", "/closed/", "/moved/", "/home/", "/late/"]
        .map(str::to_owned)
        .to_vec();
    let mut sent = 0;
    let answers = ask_paths(
        &client(),
        PageProbe::Listing,
        &origin,
        &folders,
        super::ONE_BY_ONE,
        &mut || sent += 1,
    );
    // One GET for each folder, in order, and no redirect followed.
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), folders);
    assert_eq!(sent, folders.len());
    let not = || PathResult::NotFound {};
    assert_eq!(
        answers,
        [
            answer("/open/", Some(200), PathResult::Found {}),
            answer("/big/", Some(200), PathResult::Found {}),
            answer("/closed/", Some(403), not()),
            answer("/moved/", Some(301), not()),
            answer("/home/", Some(200), not()),
            answer("/late/", Some(200), not()),
        ]
    );
    // An address asks at most MAX_LISTING_FOLDERS, and says there are more.
    let listings = PagePaths::Asked {
        paths: answers[..MAX_LISTING_FOLDERS].to_vec(),
        more: true,
    };
    assert!(listings.valid(PageProbe::Listing));
    assert!(!listings.clean());
    let too_many = PagePaths::Asked {
        paths: answers,
        more: true,
    };
    assert!(!too_many.valid(PageProbe::Listing));
}

#[test]
fn a_rate_limit_or_a_failed_request_stops_the_other_folders() {
    let (origin, asked) = server(|path| match path {
        "/b/" => response("429 Too Many Requests", "Retry-After: 60\r\n", b""),
        _ => html("404 Not Found", b"missing"),
    });
    let folders = ["/a/", "/b/", "/c/"].map(str::to_owned).to_vec();
    let answers = ask_paths(
        &client(),
        PageProbe::Listing,
        &origin,
        &folders,
        super::ONE_BY_ONE,
        &mut || {},
    );
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), ["/a/", "/b/"]);
    assert_eq!(
        answers,
        [
            answer("/a/", Some(404), PathResult::NotFound {}),
            answer("/b/", Some(429), PathResult::RateLimited {}),
            answer("/c/", None, PathResult::Stopped {}),
        ]
    );

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let answers = ask_paths(
        &client(),
        PageProbe::Listing,
        &origin,
        &folders[..2],
        super::ONE_BY_ONE,
        &mut || {},
    );
    assert_eq!(
        answers,
        [
            answer(
                "/a/",
                None,
                PathResult::Failed {
                    key: "error.connection".into()
                }
            ),
            answer("/b/", None, PathResult::Stopped {}),
        ]
    );
    for folders in [answers, Vec::new()] {
        assert!(
            PagePaths::Asked {
                paths: folders,
                more: true
            }
            .valid(PageProbe::Listing)
        );
    }
}

fn page(folders: &[&str], more: bool) -> PageFiles {
    PageFiles::Read {
        folders: Chosen {
            paths: folders.iter().map(|path| (*path).to_owned()).collect(),
            more,
        },
        maps: Chosen::default(),
    }
}

fn clean_list() -> super::List {
    super::clean()
}

#[test]
fn each_place_asked_and_each_request_is_told_as_a_step() {
    let mut lists = Lists::new(
        |_: &str, _: &[String], sent: &mut dyn FnMut()| {
            sent();
            sent();
            clean_list()
        },
        |_: PageProbe, _: &str, folders: &[String], sent: &mut dyn FnMut()| {
            folders
                .iter()
                .map(|path| {
                    sent();
                    answer(path, Some(404), PathResult::NotFound {})
                })
                .collect()
        },
        OwnPaths::default(),
    );
    let address = Url::parse("https://shop.test/app/page").unwrap();
    let mut steps = Vec::new();
    lists.for_address(&address, &page(&["/a/", "/b/"], false), &mut |step| {
        steps.push(step);
    });
    let files = |place: &str, sent| Step::ExposedFiles {
        place: place.to_owned(),
        sent,
        total: 1 + FILES.len(),
    };
    let listings = |sent| Step::Listings { sent, total: 2 };
    assert_eq!(
        steps,
        [
            files("https://shop.test", 0),
            files("https://shop.test", 1),
            files("https://shop.test", 2),
            files("https://shop.test/app/", 0),
            files("https://shop.test/app/", 1),
            files("https://shop.test/app/", 2),
            listings(0),
            listings(1),
            listings(2),
        ]
    );
    // The same address again sends nothing, so it tells nothing.
    steps.clear();
    lists.for_address(&address, &page(&["/a/", "/b/"], false), &mut |step| {
        steps.push(step);
    });
    assert_eq!(steps, []);
}

#[test]
fn a_folder_asked_in_a_scan_keeps_its_answer_and_a_site_that_slowed_gets_no_more() {
    let calls = RefCell::new(Vec::new());
    let mut lists = Lists::new(
        |base: &str, _: &[String], _: &mut dyn FnMut()| {
            if base == "https://slow.test" {
                super::slowed()
            } else {
                clean_list()
            }
        },
        |probe: PageProbe, origin: &str, folders: &[String], _: &mut dyn FnMut()| {
            assert_eq!(probe, PageProbe::Listing);
            calls
                .borrow_mut()
                .push(format!("{origin} {}", folders.join(" ")));
            folders
                .iter()
                .enumerate()
                .map(|(at, path)| match path.as_str() {
                    "/open/" => answer(path, Some(200), PathResult::Found {}),
                    "/slow/" => answer(path, Some(429), PathResult::RateLimited {}),
                    // A folder the closure does not stop is stopped anyway.
                    _ if at > 0 && folders[at - 1] == "/slow/" => {
                        answer(path, None, PathResult::Stopped {})
                    }
                    _ => answer(path, Some(404), PathResult::NotFound {}),
                })
                .collect()
        },
        OwnPaths::default(),
    );
    let mut listings_of = |address: &str, folders: PageFiles| {
        let files = lists.for_address(&Url::parse(address).unwrap(), &folders, &mut |_| {});
        assert!(files.valid(), "{address} {files:?}");
        (files.listings, files.folder)
    };
    let not = |path: &str| answer(path, Some(404), PathResult::NotFound {});
    let stopped = |path: &str| answer(path, None, PathResult::Stopped {});
    let asked = |paths: Vec<PathAnswer>, more| PagePaths::Asked { paths, more };

    assert_eq!(
        listings_of("https://shop.test/", page(&["/a/", "/open/"], false)).0,
        asked(
            vec![
                not("/a/"),
                answer("/open/", Some(200), PathResult::Found {})
            ],
            false
        )
    );
    // A folder asked for an earlier address is not asked again.
    assert_eq!(
        listings_of("https://shop.test/x", page(&["/open/", "/c/"], true)).0,
        asked(
            vec![
                answer("/open/", Some(200), PathResult::Found {}),
                not("/c/")
            ],
            true
        )
    );
    assert_eq!(
        listings_of("https://shop.test/y", page(&["/a/", "/c/"], false)).0,
        asked(vec![not("/a/"), not("/c/")], false)
    );
    assert_eq!(
        listings_of("https://shop.test/z", PageFiles::NotRead).0,
        PagePaths::PageNotRead {}
    );
    assert_eq!(
        listings_of("https://shop.test/w", page(&[], false)).0,
        asked(Vec::new(), false)
    );
    // Another origin is asked on its own.
    assert_eq!(
        listings_of("https://blog.test/", page(&["/a/"], false)).0,
        asked(vec![not("/a/")], false)
    );
    // After a 429 no new folder of that site is asked: neither the folders of its
    // pages nor the first folder of an address.
    assert_eq!(
        listings_of("https://late.test/", page(&["/b/", "/slow/", "/d/"], false)).0,
        asked(
            vec![
                not("/b/"),
                answer("/slow/", Some(429), PathResult::RateLimited {}),
                stopped("/d/")
            ],
            false
        )
    );
    assert_eq!(
        listings_of(
            "https://late.test/app/p",
            page(&["/d/", "/b/", "/e/"], false)
        ),
        (
            asked(vec![stopped("/d/"), not("/b/"), stopped("/e/")], false),
            Some(Folder::Stopped {
                path: "/app/".into()
            })
        )
    );
    // A site that slowed at its own list is asked about no folder.
    assert_eq!(
        listings_of("https://slow.test/", page(&["/a/"], false)).0,
        asked(vec![stopped("/a/")], false)
    );
    assert_eq!(
        *calls.borrow(),
        [
            "https://shop.test /a/ /open/",
            "https://shop.test /c/",
            "https://blog.test /a/",
            "https://late.test /b/ /slow/ /d/",
        ]
    );
}

#[test]
fn rows_name_each_folder_that_lists_its_files_and_group_the_rest() {
    let folders = vec![
        answer("/uploads/", Some(200), PathResult::Found {}),
        answer("/assets/js/", Some(404), PathResult::NotFound {}),
        answer("/assets/css/", Some(403), PathResult::NotFound {}),
        answer("/img/", Some(404), PathResult::NotFound {}),
        answer("/media/", Some(429), PathResult::RateLimited {}),
    ];
    let mut cut = folders.clone();
    cut[4] = answer("/media/", None, PathResult::Stopped {});
    let rows = |listings: &PagePaths, language| {
        let mut rows = Vec::new();
        listings.push_rows(PageProbe::Listing, language, &mut rows);
        rows
    };
    let en = crate::text::Language::En;
    assert_eq!(
        rows(
            &PagePaths::Asked {
                paths: folders.clone(),
                more: true
            },
            en
        ),
        [
            ("Folder listings", "Folders the page loads files from: 5"),
            ("/uploads/", "Shows a list of its files (HTTP 200)"),
            ("No list of files (HTTP 404)", "/assets/js/, /img/"),
            ("No list of files (HTTP 403)", "/assets/css/"),
            (
                "/media/",
                "Not checked, the site asked to slow down (HTTP 429)"
            ),
            (
                "Other folders",
                "Not checked: the page also loads files from other folders of this site, \
                 and each address checks at most 5"
            ),
        ]
        .map(|(label, value)| (label.to_owned(), value.to_owned()))
    );
    let stopped = rows(
        &PagePaths::Asked {
            paths: cut,
            more: false,
        },
        en,
    );
    assert_eq!(stopped.len(), 5, "{stopped:?}");
    assert!(
        stopped[4].1.contains("/media/") && !stopped[4].1.contains('{'),
        "{stopped:?}"
    );
    for language in [en, crate::text::Language::Pl] {
        for listings in [
            PagePaths::PageNotRead {},
            PagePaths::Asked {
                paths: Vec::new(),
                more: false,
            },
            PagePaths::Asked {
                paths: folders.clone(),
                more: true,
            },
        ] {
            let rows = rows(&listings, language);
            assert!(
                rows.iter()
                    .all(|(label, value)| !label.contains('{') && !value.contains('{')),
                "{rows:?}"
            );
            assert_eq!(rows[0].0, language.text("exposedFiles.listings"));
        }
    }
    assert_eq!(MAX_LISTING_FOLDERS, 5);
}
