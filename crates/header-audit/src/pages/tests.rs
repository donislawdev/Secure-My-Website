use super::{
    Collector, FileFormat, FoundPage, LookIn, MAX_FOUND_PAGES, MAX_SITEMAP_FILES, PageSource,
    parse_pages_file, render_url_list, robots,
    site::{Fetch, Response, Wanted, search, unless_stopped},
    sitemap::{self, Kind, SitemapError},
    suggest,
};
use crate::{AuditError, scan::parse_address_list};
use reqwest::Url;
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

fn entries(xml: &[u8], limit: u64) -> Result<(Kind, Vec<Option<String>>), SitemapError> {
    let mut found = Vec::new();
    let kind = sitemap::read(xml, limit, &mut |_, loc| found.push(loc.map(str::to_owned)))?;
    Ok((kind, found))
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

const URLSET: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE urlset [<!ENTITY secret "https://shop.test/expanded">]>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
  <url><loc> https://shop.test/ </loc><lastmod>2026-11-30</lastmod></url>
  <url><loc><![CDATA[https://shop.test/blog?page=1]]></loc></url>
  <url><loc>https://shop.test/a?x=1&amp;y=2</loc>
    <image:image><image:loc>https://cdn.test/picture.png</image:loc></image:image></url>
  <url><loc>https://shop.test/&#x63;afe</loc></url>
  <url><loc>&secret;</loc></url>
  <url><loc/></url>
  <url><priority>0.5</priority></url>
</urlset>"#;

#[test]
fn a_sitemap_gives_the_loc_of_each_url_entry_and_nothing_else() {
    let (kind, found) = entries(URLSET.as_bytes(), 1 << 20).unwrap();
    assert_eq!(kind, Kind::Pages);
    assert_eq!(
        found,
        [
            Some("https://shop.test/".to_owned()),
            Some("https://shop.test/blog?page=1".to_owned()),
            Some("https://shop.test/a?x=1&y=2".to_owned()),
            Some("https://shop.test/cafe".to_owned()),
            // An entity of the document type is never expanded.
            None,
            None,
        ]
    );
    // The same document compressed, with a byte order mark, gives the same entries.
    let mut marked = b"\xef\xbb\xbf".to_vec();
    marked.extend_from_slice(URLSET.as_bytes());
    assert_eq!(entries(&gzip(&marked), 1 << 20).unwrap().1, found);
}

#[test]
fn a_sitemap_index_and_a_prefixed_sitemap_are_read_by_local_name() {
    let index = r#"<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <sitemap><loc>https://shop.test/pages.xml</loc></sitemap>
        <sitemap><loc>https://shop.test/posts.xml.gz</loc></sitemap></sitemapindex>"#;
    let (kind, found) = entries(index.as_bytes(), 1 << 20).unwrap();
    assert_eq!(kind, Kind::Index);
    assert_eq!(found.len(), 2);
    let prefixed = r#"<sm:urlset xmlns:sm="http://www.sitemaps.org/schemas/sitemap/0.9">
        <sm:url><sm:loc>https://shop.test/x</sm:loc></sm:url>
        <sm:url><loc>https://shop.test/other-namespace</loc></sm:url></sm:urlset>"#;
    assert_eq!(
        entries(prefixed.as_bytes(), 1 << 20).unwrap().1,
        [Some("https://shop.test/x".to_owned())]
    );
    assert_eq!(
        entries(b"<urlset/>", 1 << 20).unwrap(),
        (Kind::Pages, vec![])
    );
}

#[test]
fn a_document_that_is_not_a_readable_sitemap_within_the_limit_is_refused() {
    // An HTML page, as many sites answer for a missing sitemap.
    assert_eq!(
        entries(
            b"<!doctype html><html><body>Not found</body></html>",
            1 << 20
        ),
        Err(SitemapError::NotSitemap)
    );
    assert_eq!(
        entries(b"<urlset><url></urlset>", 1 << 20),
        Err(SitemapError::Xml)
    );
    // Cut off after a whole entry, which nothing but the missing end gives away.
    assert_eq!(
        entries(
            b"<urlset><url><loc>https://shop.test/a</loc></url>",
            1 << 20
        ),
        Err(SitemapError::Xml)
    );
    assert_eq!(entries(b"", 1 << 20), Err(SitemapError::NotSitemap));
    // Exactly at the limit is fine, one byte over is not, also after decompression.
    let small = b"<urlset><url><loc>https://shop.test/</loc></url></urlset>";
    assert!(entries(small, small.len() as u64).is_ok());
    assert_eq!(
        entries(small, small.len() as u64 - 1),
        Err(SitemapError::TooLarge)
    );
    let mut bomb = b"<urlset>".to_vec();
    bomb.extend(std::iter::repeat_n(b' ', 4 << 20));
    bomb.extend_from_slice(b"</urlset>");
    let compressed = gzip(&bomb);
    assert!(compressed.len() < 64 * 1024);
    assert_eq!(entries(&compressed, 1 << 20), Err(SitemapError::TooLarge));
}

#[test]
fn robots_txt_lists_its_sitemap_lines_only() {
    let text = "User-agent: *\r\nDisallow: /admin\r\nsitemap: https://shop.test/a.xml\r\n  SITEMAP :  /relative.xml  # comment\n# Sitemap: https://shop.test/commented.xml\nSitemap:\nAllow: /";
    assert_eq!(
        robots::sitemaps(text),
        ["https://shop.test/a.xml", "/relative.xml"]
    );
}

fn file(text: &str, extension: Option<&str>) -> super::FoundPages {
    parse_pages_file(text.as_bytes(), extension).unwrap()
}

fn addresses(found: &super::FoundPages) -> Vec<&str> {
    found
        .pages
        .iter()
        .map(|page| page.address.as_str())
        .collect()
}

#[test]
fn a_text_list_keeps_each_usable_address_once_and_counts_the_rest() {
    let found = file(
        "\u{feff}# pages\nshop.test/a\n\nhttps://shop.test/a?ref=mail\nhttps://shop.test/b#top\nnot a host\nftp://shop.test/\nhttp://other.test/\n",
        Some("txt"),
    );
    assert_eq!(
        found.source,
        PageSource::File {
            format: FileFormat::Text,
            column: None
        }
    );
    assert_eq!(
        addresses(&found),
        [
            "https://shop.test/a",
            "https://shop.test/b",
            "http://other.test/"
        ]
    );
    assert_eq!(found.notes.listed, 6);
    assert_eq!(found.notes.repeated, 1);
    assert_eq!(found.notes.invalid, 2);
}

#[test]
fn a_csv_file_reads_the_column_of_addresses() {
    // A semicolon file with a header, a quoted cell and a blank row.
    let found = file(
        "Title;URL;Status\r\n\"Home; main\";https://shop.test/;200\r\n;;\r\nBlog;\"https://shop.test/blog\";200\r\nBroken;Home;404\r\n",
        Some("csv"),
    );
    assert_eq!(
        addresses(&found),
        ["https://shop.test/", "https://shop.test/blog"]
    );
    assert_eq!(found.notes.invalid, 1);
    let PageSource::File {
        column: Some(column),
        ..
    } = &found.source
    else {
        panic!("a CSV source names its column");
    };
    assert_eq!((column.number, column.name.as_deref()), (2, Some("URL")));
    // Without a header the first column with an address is used.
    let found = file(
        "a,https://shop.test/x\nb,https://shop.test/y\n",
        Some("csv"),
    );
    assert_eq!(
        addresses(&found),
        ["https://shop.test/x", "https://shop.test/y"]
    );
    // An unknown header is fine when the first row below it has an address.
    let found = file(
        "Page title\tLink target\nHome\thttps://shop.test/\n",
        Some("tsv"),
    );
    assert_eq!(addresses(&found), ["https://shop.test/"]);
    assert_eq!(
        parse_pages_file(b"Title,Status\nHome,200\n", Some("csv")),
        Err("pages.noColumn".into())
    );
    assert!(file("", Some("csv")).pages.is_empty());
}

#[test]
fn a_file_is_read_as_a_sitemap_by_its_content() {
    let found = parse_pages_file(&gzip(URLSET.as_bytes()), Some("txt")).unwrap();
    assert_eq!(
        found.source,
        PageSource::File {
            format: FileFormat::Sitemap,
            column: None
        }
    );
    assert_eq!(found.pages.len(), 4);
    assert_eq!(found.notes.invalid, 2);
    let index = "<sitemapindex><sitemap><loc>https://shop.test/a.xml</loc></sitemap><sitemap><loc>https://shop.test/b.xml</loc></sitemap></sitemapindex>";
    let error = parse_pages_file(index.as_bytes(), Some("xml")).unwrap_err();
    assert_eq!((error.key, error.count), ("pages.fileIndex", Some(2)));
    // Excel saves "Unicode text" as UTF-16, in either byte order.
    for bom in [[0xff, 0xfe], [0xfe, 0xff]] {
        let mut bytes = bom.to_vec();
        bytes.extend_from_slice(b"h\0t\0t\0p\0");
        assert_eq!(
            parse_pages_file(&bytes, Some("txt")),
            Err("pages.fileUtf16".into())
        );
    }
}

#[test]
fn entries_that_are_not_utf8_are_counted_and_the_others_are_read() {
    // A semicolon CSV saved by a spreadsheet in a Windows code page: a title, the
    // header of another column and one address hold a byte that is not UTF-8.
    let found = parse_pages_file(
        b"Title \xb3;url\r\nHome \xb3;https://shop.test/\r\nOld;https://shop.test/old\xb3\r\nAbout;https://shop.test/about\r\n",
        Some("csv"),
    )
    .unwrap();
    assert_eq!(
        addresses(&found),
        ["https://shop.test/", "https://shop.test/about"]
    );
    let notes = &found.notes;
    assert_eq!((notes.listed, notes.not_text, notes.invalid), (3, 1, 0));
    assert!(
        found
            .note_lines()
            .iter()
            .any(|line| line.contains("not UTF-8"))
    );
    // In a text list a comment in another encoding is still a comment.
    let found = parse_pages_file(
        b"# Pages \xb3\nhttps://shop.test/\nhttps://shop.test/old\xb3\n",
        Some("txt"),
    )
    .unwrap();
    assert_eq!(addresses(&found), ["https://shop.test/"]);
    assert_eq!((found.notes.listed, found.notes.not_text), (2, 1));
    // A header that would reorder the line it is shown on is not shown.
    let found = file("\u{202e}url\nhttps://shop.test/\n", Some("csv"));
    let PageSource::File {
        column: Some(column),
        ..
    } = &found.source
    else {
        panic!("a CSV source names its column");
    };
    assert_eq!((column.number, column.name.as_deref()), (1, None));
    // The window gets each text as a key with its values.
    let choice = file("Title;url\nHome;https://shop.test/\n", Some("csv"))
        .into_choice(Some("pages.csv".into()));
    assert_eq!(
        serde_json::to_value(&choice).unwrap(),
        serde_json::json!({
            "pages": [{"address": "https://shop.test/", "section": "https://shop.test/", "level": 0}],
            "suggested": [0],
            "source": {"key": "pages.sourceCsvFile", "values": {}},
            "notes": [{"key": "pages.noteColumnNamed", "values": {"name": "url", "number": "2"}}],
            "mayMissPages": false,
            "fileName": "pages.csv"
        })
    );
    // A header is shown as it is, never read as a placeholder of the message.
    let found = file("{number}\nhttps://shop.test/\n", Some("csv"));
    assert_eq!(
        found.note_lines().last().map(String::as_str),
        Some("Addresses read from column 1, \"{number}\".")
    );
}

fn page(address: &str) -> FoundPage {
    let mut collector = Collector::new(None);
    collector.offer(Url::parse(address).ok());
    collector
        .finish(PageSource::Site {
            origin: String::new(),
        })
        .pages
        .remove(0)
}

#[test]
fn the_sample_takes_the_home_page_then_one_page_per_section_and_level() {
    let pages: Vec<FoundPage> = [
        "https://shop.test/blog",
        "https://shop.test/blog/a",
        "https://shop.test/",
        "https://shop.test/blog/b",
        "https://shop.test/shop/x",
        "https://shop.test/shop/x/y",
    ]
    .into_iter()
    .map(page)
    .collect();
    assert_eq!(pages[1].section, "https://shop.test/blog");
    assert_eq!(
        (pages[2].section.as_str(), pages[2].level),
        ("https://shop.test/", 0)
    );
    assert_eq!(suggest(&pages), [2, 0, 4, 1, 5]);
    // A flat site has one page per section, and the sample stops at a full scan.
    let flat: Vec<FoundPage> = (0..30)
        .map(|n| page(&format!("https://shop.test/page-{n}")))
        .collect();
    assert_eq!(suggest(&flat), (0..20).collect::<Vec<_>>());
    // Two sites: both home pages first.
    let two: Vec<FoundPage> = ["https://a.test/x", "https://b.test/", "https://a.test/"]
        .into_iter()
        .map(page)
        .collect();
    assert_eq!(suggest(&two), [1, 2, 0]);
    assert!(suggest(&[]).is_empty());
}

#[test]
fn the_page_limit_keeps_the_first_pages_and_counts_the_others() {
    let mut list = String::new();
    for n in 0..=MAX_FOUND_PAGES {
        list.push_str(&format!("https://shop.test/{n}\n"));
    }
    let found = file(&list, None);
    assert_eq!(found.pages.len(), MAX_FOUND_PAGES);
    assert_eq!(found.notes.over_limit, 1);
    assert_eq!(found.notes.listed, MAX_FOUND_PAGES + 1);
}

/// A canned answer: the status, a redirect target and the body, or why the request
/// failed.
type Answer = Result<(u16, Option<&'static str>, Vec<u8>), AuditError>;

/// Answers from a table of responses and records the requests.
#[derive(Default)]
struct Fake {
    responses: HashMap<String, Answer>,
    requested: Vec<String>,
    /// How long each request may take.
    times: Vec<Duration>,
}

impl Fake {
    fn with(mut self, url: &str, status: u16, body: &str) -> Self {
        self.responses
            .insert(url.to_owned(), Ok((status, None, body.as_bytes().to_vec())));
        self
    }

    fn redirect(mut self, url: &str, to: &'static str) -> Self {
        self.responses
            .insert(url.to_owned(), Ok((301, Some(to), Vec::new())));
        self
    }
}

impl Fetch for Fake {
    fn get(&mut self, url: &Url, _: Wanted, time: Duration) -> Result<Response, AuditError> {
        self.requested.push(url.as_str().to_owned());
        self.times.push(time);
        let (status, location, body) = self
            .responses
            .get(url.as_str())
            .cloned()
            .unwrap_or(Ok((404, None, Vec::new())))?;
        Ok(Response {
            status,
            location: location.map(|to| url.join(to).unwrap()),
            encoded: false,
            body: Box::new(std::io::Cursor::new(body)),
        })
    }
}

fn run(fake: &mut Fake, input: &str) -> Result<super::FoundPages, super::PagesError> {
    run_in(fake, input, LookIn::Sitemaps)
}

fn run_in(
    fake: &mut Fake,
    input: &str,
    look_in: LookIn,
) -> Result<super::FoundPages, super::PagesError> {
    search(
        &crate::parse_target(input).unwrap(),
        look_in,
        fake,
        Instant::now() + Duration::from_secs(60),
        &AtomicBool::new(false),
    )
}

/// A site whose every answer is a sitemap that never ends. The first read sets the
/// stop flag, as a person pressing Stop during a long download.
struct EndlessSite {
    stop: Arc<AtomicBool>,
    given: Arc<AtomicUsize>,
}

struct Endless {
    stop: Arc<AtomicBool>,
    given: Arc<AtomicUsize>,
}

impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let entry: &[u8] = if self.given.load(Ordering::Relaxed) == 0 {
            b"<urlset>"
        } else {
            b"<url><loc>https://shop.test/a</loc></url>"
        };
        self.stop.store(true, Ordering::Release);
        let count = entry.len().min(buf.len());
        buf[..count].copy_from_slice(&entry[..count]);
        self.given.fetch_add(count, Ordering::Relaxed);
        Ok(count)
    }
}

impl Fetch for EndlessSite {
    fn get(&mut self, _: &Url, _: Wanted, _: Duration) -> Result<Response, AuditError> {
        Ok(Response {
            status: 200,
            location: None,
            encoded: false,
            body: Box::new(Endless {
                stop: Arc::clone(&self.stop),
                given: Arc::clone(&self.given),
            }),
        })
    }
}

#[test]
fn a_stop_ends_the_search_while_a_long_sitemap_is_read() {
    let stop = Arc::new(AtomicBool::new(false));
    let given = Arc::new(AtomicUsize::new(0));
    let mut site = EndlessSite {
        stop: Arc::clone(&stop),
        given: Arc::clone(&given),
    };
    let result = search(
        &crate::parse_target("https://shop.test/sitemap.xml").unwrap(),
        LookIn::Sitemaps,
        &mut site,
        Instant::now() + Duration::from_secs(60),
        &stop,
    );
    assert_eq!(result, Err("pages.stopped".into()));
    // Without the stop the sitemap would be read up to its 50 MiB limit.
    assert!(given.load(Ordering::Relaxed) < 64 * 1024);
}

fn urlset(pages: &[&str]) -> String {
    let entries: String = pages
        .iter()
        .map(|page| format!("<url><loc>{page}</loc></url>"))
        .collect();
    format!("<urlset>{entries}</urlset>")
}

fn index(sitemaps: &[&str]) -> String {
    let entries: String = sitemaps
        .iter()
        .map(|sitemap| format!("<sitemap><loc>{sitemap}</loc></sitemap>"))
        .collect();
    format!("<sitemapindex>{entries}</sitemapindex>")
}

#[test]
fn a_site_search_follows_robots_txt_and_the_index_on_the_site_only() {
    let mut fake = Fake::default()
        .with(
            "https://shop.test/robots.txt",
            200,
            "Sitemap: https://shop.test/index.xml\nSitemap: https://cdn.test/sitemap.xml\n",
        )
        .with(
            "https://shop.test/index.xml",
            200,
            &index(&[
                "https://shop.test/pages.xml",
                "https://shop.test/index.xml",
                "https://shop.test/broken.xml",
                "https://other.test/pages.xml",
            ]),
        )
        .with(
            "https://shop.test/pages.xml",
            200,
            &urlset(&[
                "https://shop.test/",
                "https://shop.test/a",
                "https://other.test/b",
            ]),
        );
    let found = run(&mut fake, "shop.test").unwrap();
    assert_eq!(
        found.source,
        PageSource::Site {
            origin: "https://shop.test".into()
        }
    );
    assert_eq!(
        addresses(&found),
        ["https://shop.test/", "https://shop.test/a"]
    );
    assert_eq!(found.notes.other_site, 1);
    assert_eq!(found.notes.sitemaps_read, 2);
    assert_eq!(found.notes.sitemaps_failed, 1, "broken.xml answers 404");
    assert_eq!(
        found.notes.sitemaps_skipped, 2,
        "two sitemaps on other hosts"
    );
    assert_eq!(
        fake.requested,
        [
            "https://shop.test/robots.txt",
            "https://shop.test/index.xml",
            "https://shop.test/pages.xml",
            "https://shop.test/broken.xml",
        ],
        "nothing on another host and nothing twice"
    );
}

#[test]
fn a_site_without_robots_lines_falls_back_to_sitemap_xml() {
    let mut fake = Fake::default()
        .redirect(
            "http://shop.test/robots.txt",
            "https://shop.test/robots.txt",
        )
        .with("https://shop.test/robots.txt", 200, "User-agent: *\n")
        .with(
            "http://shop.test/sitemap.xml",
            200,
            &urlset(&["https://shop.test/x"]),
        );
    let found = run(&mut fake, "http://shop.test/").unwrap();
    // The HTTPS page is the same-host upgrade of the HTTP site.
    assert_eq!(addresses(&found), ["https://shop.test/x"]);
    let mut empty = Fake::default();
    assert_eq!(
        run(&mut empty, "https://shop.test/").unwrap_err().key,
        "pages.noSitemap"
    );
    let mut elsewhere = Fake::default().with(
        "https://shop.test/robots.txt",
        200,
        "Sitemap: https://cdn.test/s.xml",
    );
    assert_eq!(
        run(&mut elsewhere, "https://shop.test/").unwrap_err().key,
        "pages.sitemapOtherHost"
    );
}

#[test]
fn an_address_with_a_path_is_read_as_a_sitemap_first() {
    let mut fake = Fake::default().with(
        "https://shop.test/sitemap_index.xml?lang=en",
        200,
        &urlset(&["https://shop.test/p"]),
    );
    let found = run(&mut fake, "https://shop.test/sitemap_index.xml?lang=en#x").unwrap();
    assert_eq!(
        found.source,
        PageSource::Sitemap {
            address: "https://shop.test/sitemap_index.xml".into()
        }
    );
    assert_eq!(fake.requested.len(), 1, "robots.txt is not needed");
    // A page that is not a sitemap leads to the sitemaps of its site.
    let mut fake = Fake::default()
        .with("https://shop.test/shop", 200, "<!doctype html><p>Shop</p>")
        .with(
            "https://shop.test/sitemap.xml",
            200,
            &urlset(&["https://shop.test/q"]),
        );
    let found = run(&mut fake, "https://shop.test/shop").unwrap();
    assert!(found.notes.not_sitemap);
    assert_eq!(addresses(&found), ["https://shop.test/q"]);
}

/// What was read before a sitemap broke off is a result, and the note says it is not all.
#[test]
fn a_sitemap_that_breaks_off_keeps_the_pages_before_the_break() {
    const CUT: &str = "<urlset><url><loc>https://shop.test/a</loc></url><url><loc>https://sh";
    for (input, look_in) in [
        ("https://shop.test/", LookIn::Sitemaps),
        ("https://shop.test/sitemap.xml", LookIn::Sitemaps),
        ("https://shop.test/sitemap.xml", LookIn::LinksAndSitemaps),
    ] {
        let mut fake = Fake::default().with("https://shop.test/sitemap.xml", 200, CUT);
        let found = run_in(&mut fake, input, look_in).unwrap();
        assert_eq!(addresses(&found), ["https://shop.test/a"], "{input}");
        assert_eq!(found.notes.sitemaps_failed, 1);
        assert!(!found.notes.not_sitemap && !found.notes.no_sitemap);
        assert!(found.may_miss_pages());
    }
    // Nothing before the break is no result.
    let mut fake = Fake::default().with("https://shop.test/sitemap.xml", 200, "<urlset><url>");
    assert_eq!(run(&mut fake, "shop.test").unwrap_err().key, "pages.xml");
}

#[test]
fn a_site_search_stops_at_its_limits_and_says_so() {
    let children: Vec<String> = (0..MAX_SITEMAP_FILES + 5)
        .map(|n| format!("https://shop.test/s{n}.xml"))
        .collect();
    let refs: Vec<&str> = children.iter().map(String::as_str).collect();
    let mut fake = Fake::default().with("https://shop.test/index.xml", 200, &index(&refs));
    for child in &children {
        fake = fake.with(child, 200, &urlset(&[child]));
    }
    let found = run(&mut fake, "https://shop.test/index.xml").unwrap();
    assert_eq!(found.notes.sitemaps_read, MAX_SITEMAP_FILES);
    assert_eq!(found.notes.sitemaps_skipped, 6);
    assert_eq!(fake.requested.len(), MAX_SITEMAP_FILES);
    // A site that does not answer is an error, not an empty result.
    let mut down = Fake::default();
    down.responses.insert(
        "https://down.test/robots.txt".into(),
        Err(AuditError::Connection),
    );
    assert_eq!(
        run(&mut down, "down.test").unwrap_err().key,
        "error.connection"
    );
    // No time left: nothing is requested.
    let mut late = Fake::default();
    let error = search(
        &Url::parse("https://shop.test/").unwrap(),
        LookIn::Sitemaps,
        &mut late,
        Instant::now(),
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert_eq!(error.key, "error.timeout");
    assert!(late.requested.is_empty());
    let stopped = search(
        &Url::parse("https://shop.test/").unwrap(),
        LookIn::Sitemaps,
        &mut Fake::default(),
        Instant::now() + Duration::from_secs(60),
        &AtomicBool::new(true),
    );
    assert_eq!(stopped.unwrap_err().key, "pages.stopped");
}

#[test]
fn a_redirect_off_the_site_is_not_followed() {
    let mut fake = Fake::default()
        .with(
            "https://shop.test/robots.txt",
            200,
            "Sitemap: https://shop.test/moved.xml",
        )
        .redirect(
            "https://shop.test/moved.xml",
            "https://cdn.test/sitemap.xml",
        );
    assert_eq!(run(&mut fake, "shop.test").unwrap_err().key, "pages.status");
    assert!(!fake.requested.iter().any(|url| url.contains("cdn.test")));
}

const ALL: LookIn = LookIn::LinksAndSitemaps;

const HOME: &str = r##"<!doctype html><title>Shop</title>
    <a href="/">Home</a> <a href="/login">Log in</a> <a href="#main">Skip</a>
    <a href="/shop/?add-to-cart=12">Buy</a> <a href="/shop/">Shop</a> <a href="/shop/a">A</a>
    <a href="/logout">Log out</a> <a href="/prices.pdf">Prices</a> <a href="/map" download>Map</a>
    <a href="https://other.test/">Other</a> <a href="mailto:a@shop.test">Mail</a>"##;

fn suggested(found: &super::FoundPages) -> Vec<&str> {
    found.suggested_addresses()
}

#[test]
fn a_page_gives_its_links_before_the_sitemaps_of_its_site() {
    let mut fake = Fake::default().with("https://shop.test/", 200, HOME).with(
        "https://shop.test/sitemap.xml",
        200,
        &urlset(&["https://shop.test/login", "https://shop.test/blog/first"]),
    );
    let found = run_in(&mut fake, "shop.test", ALL).unwrap();
    assert_eq!(
        found.source,
        PageSource::Links {
            address: "https://shop.test/".into(),
            sitemaps_of: Some("https://shop.test".into()),
        }
    );
    assert_eq!(
        addresses(&found),
        [
            "https://shop.test/",
            "https://shop.test/login",
            "https://shop.test/shop/",
            "https://shop.test/shop/a",
            "https://shop.test/logout",
            "https://shop.test/prices.pdf",
            "https://shop.test/map",
            "https://shop.test/blog/first",
        ],
        "the shop replaces the link that buys something"
    );
    assert_eq!(
        suggested(&found),
        [
            "https://shop.test/",
            "https://shop.test/login",
            "https://shop.test/shop/",
            "https://shop.test/blog/first",
            "https://shop.test/shop/a",
        ]
    );
    let notes = &found.notes;
    assert_eq!(
        (
            notes.links,
            notes.not_suggested,
            notes.other_site,
            notes.sitemaps_read
        ),
        (9, 3, 1, 1)
    );
    assert!(!found.may_miss_pages(), "{:?}", found.note_lines());
    // The link that only a person may choose is in the saved list, commented out.
    let list = render_url_list(&found).unwrap();
    assert!(list.contains("\n# https://shop.test/logout\n"));
}

#[test]
fn a_page_of_a_site_without_a_sitemap_is_enough() {
    let mut fake = Fake::default().redirect("https://shop.test/", "/en/").with(
        "https://shop.test/en/",
        200,
        r#"<a href="about">About</a>"#,
    );
    let found = run_in(&mut fake, "shop.test", ALL).unwrap();
    assert_eq!(
        found.source,
        PageSource::Links {
            address: "https://shop.test/en/".into(),
            sitemaps_of: None,
        }
    );
    // The address after the redirect is the page, and relative links start from it.
    assert_eq!(
        addresses(&found),
        ["https://shop.test/en/", "https://shop.test/en/about"]
    );
    assert_eq!(
        fake.requested,
        [
            "https://shop.test/",
            "https://shop.test/en/",
            "https://shop.test/robots.txt",
            "https://shop.test/sitemap.xml",
        ]
    );
    assert!(found.notes.no_sitemap && found.may_miss_pages());
    assert_eq!(
        found.notes.sitemaps_failed, 0,
        "the usual address was a guess"
    );
    // A page that a script fills in has nothing to read, and the result says why.
    let mut empty = Fake::default().with("https://shop.test/", 200, "<div id=root></div>");
    let found = run_in(&mut empty, "shop.test", ALL).unwrap();
    assert_eq!(addresses(&found), ["https://shop.test/"]);
    assert!(found.notes.no_links && found.may_miss_pages());
}

#[test]
fn a_page_that_cannot_be_read_leaves_the_sitemaps() {
    let sitemap = urlset(&["https://shop.test/a"]);
    let site = || Fake::default().with("https://shop.test/sitemap.xml", 200, &sitemap);
    for mut fake in [
        site().with("https://shop.test/", 403, HOME),
        site().redirect("https://shop.test/", "https://www.shop.test/"),
    ] {
        let found = run_in(&mut fake, "shop.test", ALL).unwrap();
        assert_eq!(addresses(&found).last(), Some(&"https://shop.test/a"));
        assert!(found.notes.page_unread);
        assert!(!found.notes.no_links);
        assert!(fake.requested.iter().all(|url| !url.contains("www.")));
    }
    let key = |mut fake: Fake| run_in(&mut fake, "shop.test", ALL).unwrap_err().key;
    assert_eq!(key(Fake::default()), "pages.nothingFound");
    // The usual reason, and the message has the address to search instead.
    let mut away = Fake::default().redirect("https://shop.test/", "https://www.shop.test/?from=1");
    let error = run_in(&mut away, "shop.test", ALL).unwrap_err();
    assert_eq!(error.key, "pages.redirectsAway");
    assert!(
        error.message().contains(" https://www.shop.test/, "),
        "{error:?}"
    );
    let mut down = Fake::default();
    down.responses
        .insert("https://shop.test/".into(), Err(AuditError::Connection));
    assert_eq!(key(down), "error.connection");
}

#[test]
fn a_site_that_goes_silent_after_its_page_keeps_the_links() {
    // The search has time left, so it was the site that stopped, however it did.
    for error in [AuditError::Connection, AuditError::Timeout] {
        let mut fake = Fake::default().with("https://shop.test/", 200, HOME);
        fake.responses
            .insert("https://shop.test/robots.txt".into(), Err(error));
        let found = run_in(&mut fake, "shop.test", ALL).unwrap();
        assert_eq!(found.notes.links, 9);
        assert!(found.notes.site_silent && !found.notes.out_of_time);
        assert!(!found.notes.no_sitemap, "nobody could tell");
        assert_eq!(fake.requested.len(), 2);
    }
}

#[test]
fn only_a_sitemap_may_take_all_the_time_that_is_left() {
    let mut fake = Fake::default().with("https://shop.test/", 200, HOME).with(
        "https://shop.test/sitemap.xml",
        200,
        &urlset(&["https://shop.test/a"]),
    );
    run_in(&mut fake, "shop.test", ALL).unwrap();
    let asked: Vec<_> = fake
        .requested
        .iter()
        .zip(&fake.times)
        .map(|(address, time)| (address.as_str(), *time > crate::DEADLINE))
        .collect();
    assert_eq!(
        asked,
        [
            ("https://shop.test/", false),
            ("https://shop.test/robots.txt", false),
            ("https://shop.test/sitemap.xml", true),
        ]
    );
}

#[test]
fn the_address_of_a_sitemap_gives_only_its_pages() {
    let mut fake = Fake::default().with(
        "https://shop.test/pages.xml",
        200,
        &urlset(&["https://shop.test/p"]),
    );
    let found = run_in(&mut fake, "https://shop.test/pages.xml", ALL).unwrap();
    assert_eq!(addresses(&found), ["https://shop.test/p"]);
    assert_eq!(fake.requested.len(), 1);
    assert_eq!(found.shown_notes().len(), 1, "{:?}", found.note_lines());
}

/// A base address of 4 KB and as many links as a page may hold: each link is short in the
/// page and long once resolved.
#[test]
fn a_page_of_long_links_stays_within_the_limits_of_a_list() {
    let mut html = format!(r#"<base href="/{}/">"#, "a".repeat(3000));
    for n in 0..20_000 {
        html.push_str(&format!("<a href={n}>"));
    }
    let mut fake = Fake::default().with("https://shop.test/", 200, &html);
    let found = run_in(&mut fake, "shop.test", ALL).unwrap();
    let bytes: usize = found.pages.iter().map(|page| page.address.len()).sum();
    assert!(bytes <= super::MAX_FOUND_BYTES);
    assert!(found.notes.over_limit > 0 || found.notes.page_in_part);
    render_url_list(&found).unwrap();
}

#[test]
fn a_saved_list_checks_exactly_the_suggested_pages_when_read_back() {
    let found = file(
        "https://shop.test/\nhttps://shop.test/blog\nhttps://shop.test/blog/a\nhttps://shop.test/blog/b\n",
        None,
    );
    let text = render_url_list(&found).unwrap();
    assert!(text.contains("\n# https://shop.test/blog (3 pages)\n"));
    assert!(text.contains("\n# https://shop.test/blog/b\n"));
    let listed: Vec<String> = parse_address_list(text.as_bytes())
        .unwrap()
        .into_iter()
        .map(|item| item.address)
        .collect();
    assert_eq!(
        listed,
        found
            .suggested_addresses()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        listed,
        [
            "https://shop.test/",
            "https://shop.test/blog",
            "https://shop.test/blog/a"
        ]
    );
}

#[test]
fn a_stopped_search_does_not_wait_for_a_silent_site() {
    // The search never answers, as when a site takes a request and stays silent.
    let (silent, told) = mpsc::channel();
    let ended = AtomicBool::new(false);
    let started = Instant::now();
    let found = unless_stopped(&told, &AtomicBool::new(true), &ended);
    assert_eq!(found.unwrap_err().key, "pages.stopped");
    assert!(started.elapsed() < Duration::from_secs(5));
    // The search is told, so it sends nothing after the request it waits for.
    assert!(ended.load(Ordering::Acquire));

    // An answer that came counts, also when the stop came with it.
    silent.send(Err("pages.noSitemap".into())).unwrap();
    let ended = AtomicBool::new(false);
    let found = unless_stopped(&told, &AtomicBool::new(true), &ended);
    assert_eq!(found.unwrap_err().key, "pages.noSitemap");
    assert!(!ended.load(Ordering::Acquire));

    // A search that broke is not waited for.
    drop(silent);
    let found = unless_stopped(&told, &AtomicBool::new(false), &ended);
    assert_eq!(found.unwrap_err().key, "error.worker");
}
