//! What holds whatever a site, a name server or a file says. Each function panics when it
//! does not, which is what a fuzzer reports.

use crate::{
    Report,
    accepted::AcceptedWarnings,
    auth::{BearerToken, RequestAuthentication},
    check_ids,
    comparison::compare_scans,
    export::{ReportFormat, render_scan},
    exposed_files::{OwnPaths, own},
    import::parse_scan,
    pages::{FoundPages, MAX_FOUND_PAGES, render_url_list},
    project::{ScanProject, parse_project, render_project},
    render::{
        bug_report,
        terminal::{Style, write_scan},
    },
    scan::{self, MAX_SCAN_ADDRESSES, ScanPlan, ScanRun},
    text::{Language, is_hidden},
};
use html5ever::tokenizer::{
    BufferQueue, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use reqwest::Url;

/// The elements the HTML report is made of.
const ELEMENTS: &[&str] = &[
    "a", "body", "code", "dd", "details", "div", "dl", "dt", "footer", "g", "h1", "h2", "h3", "h4",
    "h5", "h6", "head", "header", "html", "li", "main", "meta", "ol", "p", "path", "pre",
    "section", "span", "strong", "style", "summary", "svg", "table", "tbody", "td", "th", "thead",
    "title", "tr", "ul",
];

/// Their attributes, as an HTML reader writes them.
const ATTRIBUTES: &[&str] = &[
    "aria-hidden",
    "aria-labelledby",
    "charset",
    "class",
    "colspan",
    "content",
    "d",
    "data-document",
    "fill",
    "height",
    "href",
    "http-equiv",
    "id",
    "lang",
    "name",
    "scope",
    "stroke",
    "stroke-linejoin",
    "stroke-width",
    "transform",
    "viewbox",
    "width",
    "xmlns",
];

/// The report of `address` is written in every format, and the saved one opens and says
/// the same.
pub(super) fn every_report_opens_again(address: &Url, report: Report) {
    a_scan_opens_again(&ScanRun::single(scan::address(address), report));
}

pub(super) fn a_scan_opens_again(scan: &ScanRun) {
    let write = |scan, format, language| {
        render_scan(scan, format, language)
            .unwrap_or_else(|error| panic!("no {format:?} report is written: {error:?}"))
    };
    let saved = write(scan, ReportFormat::Json, Language::En);
    people_can_read(std::str::from_utf8(&saved).expect("a report is text"));
    let opened = parse_scan(&saved).unwrap_or_else(|error| {
        let saved = String::from_utf8_lossy(&saved);
        panic!("the saved report does not open: {error:?}\n{saved}")
    });
    let again = write(&opened, ReportFormat::Json, Language::En);
    assert!(
        again == saved,
        "the report says something else once it is opened:\n{}\n{}",
        String::from_utf8_lossy(&saved),
        String::from_utf8_lossy(&again)
    );
    // Both languages escape alike, so each input is written in one of them.
    let language = [Language::En, Language::Pl][saved.len() % 2];
    let markdown = write(scan, ReportFormat::Markdown, language);
    people_can_read(std::str::from_utf8(&markdown).expect("Markdown is text"));
    let page = write(scan, ReportFormat::Html, language);
    let page = std::str::from_utf8(&page).expect("a page is text");
    // The style sheet is most of the page and always the same, so it is not read again.
    let (head, rest) = page.split_once("<style>").expect("a style sheet");
    let (_, body) = rest
        .split_once("</style>")
        .expect("the end of the style sheet");
    for part in [head, body] {
        people_can_read(part);
        a_page_has_only_our_elements(part);
    }
    for check in check_ids() {
        for imported in [false, true] {
            if let Some(report) = bug_report::for_check(scan, check, imported, language) {
                people_can_read(&report);
                commands_do_what_they_say(&report);
            }
        }
    }
    let mut printed = Vec::new();
    write_scan(&mut printed, scan, false, None, None, Style::new(false)).expect("a buffer is full");
    people_can_read(std::str::from_utf8(&printed).expect("what is printed is text"));
}

/// Nothing in `text` moves the cursor of a terminal, or turns the text around it so that
/// it reads as something else.
pub(super) fn people_can_read(text: &str) {
    assert!(!text.is_empty(), "there is nothing to read");
    let hidden = text.chars().find(|ch| is_hidden(*ch) && *ch != '\n');
    assert!(hidden.is_none(), "{hidden:?} reaches people: {text:?}");
}

/// Whoever pastes the commands of a bug report runs only the program each line begins
/// with, whatever address the site gave. Every value stands in double quotes, and nothing
/// in them ends the quotes or means something to a shell.
pub(super) fn commands_do_what_they_say(report: &str) {
    let blocks = report.split("\n```\n").skip(1).step_by(2);
    for line in blocks.flat_map(str::lines) {
        let known = ["curl -sS", "dig +short ", "secure-my-website "];
        let page = "https://hstspreload.org/?domain=";
        assert!(
            known.iter().any(|start| line.starts_with(start)) || line.starts_with(page),
            "an unknown command: {line}"
        );
        for (index, part) in line.split('"').enumerate() {
            let allowed: &[u8] = if index % 2 == 0 && !line.starts_with(page) {
                b" +-._"
            } else {
                b" +-._~:/?#@&'()*,;=%|[]"
            };
            let other = part
                .bytes()
                .find(|byte| !byte.is_ascii_alphanumeric() && !allowed.contains(byte));
            assert!(other.is_none(), "{other:?} reaches a shell: {line}");
        }
        assert!(line.matches('"').count() % 2 == 0, "open quotes: {line}");
    }
}

/// Nothing a site says becomes an element or an attribute of the HTML report, or a link
/// that leaves it.
pub(super) fn a_page_has_only_our_elements(page: &str) {
    let tokenizer = Tokenizer::new(OurElements, TokenizerOpts::default());
    let queue = BufferQueue::default();
    queue.push_back(page.into());
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
}

struct OurElements;

impl TokenSink for OurElements {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        if let Token::TagToken(tag) = token {
            assert!(
                ELEMENTS.contains(&&*tag.name),
                "<{}> is not ours",
                &*tag.name
            );
            for attribute in &tag.attrs {
                let name = &*attribute.name.local;
                assert!(
                    ATTRIBUTES.contains(&name),
                    "{name} of <{}> is not ours",
                    &*tag.name
                );
                assert!(
                    name != "href" || attribute.value.starts_with('#'),
                    "a link leaves the report: {}",
                    attribute.value
                );
            }
        }
        TokenSinkResult::Continue
    }
}

/// A scan compared with itself has no new warning.
pub(super) fn nothing_changed_between(first: &ScanRun, second: &ScanRun) {
    let found = compare_scans(first, second).expect("two reports that opened compare");
    assert_eq!(found.new_warnings, 0);
    assert_eq!(found.repeated_warnings, first.warnings());
}

/// Every page found is an address a scan takes, on the site when one was searched, and
/// the list of them reads as a list of addresses.
pub(super) fn found_pages_can_be_scanned(found: &FoundPages, on_site: impl Fn(&Url) -> bool) {
    assert!(found.pages.len() <= MAX_FOUND_PAGES);
    for page in &found.pages {
        let url = Url::parse(&page.address).expect("a page found is an address");
        assert_eq!(url.as_str(), page.address);
        assert!(on_site(&url), "{url} is on another site");
    }
    let first = found.pages.iter().take(MAX_SCAN_ADDRESSES);
    let first: Vec<_> = first.map(|page| page.address.as_str()).collect();
    let suggested = found.suggested_addresses();
    for pages in [first, suggested.clone()] {
        if !pages.is_empty() {
            let plan = ScanPlan::new(&pages, false).expect("pages found can be scanned");
            assert_eq!(plan.requests(), pages);
        }
    }
    for text in found.note_lines() {
        people_can_read(&text);
    }
    people_can_read(&found.summary());
    let list = render_url_list(found).expect("the pages found fit a list");
    people_can_read(&list);
    let lines = scan::parse_address_list(list.as_bytes()).expect("the list is one of addresses");
    let mut listed: Vec<_> = lines.iter().map(|line| line.address.as_str()).collect();
    let mut suggested = suggested;
    listed.sort_unstable();
    suggested.sort_unstable();
    assert_eq!(
        listed, suggested,
        "the list asks for other pages than suggested"
    );
}

/// A plan names each address as the report will, asks nothing twice and sends a token to
/// one origin alone. Saved as a project, it is the same plan.
pub(super) fn a_plan_asks_what_it_says(plan: &ScanPlan) {
    assert!((1..=MAX_SCAN_ADDRESSES).contains(&plan.requests().len()));
    let urls: Vec<_> = plan
        .requests()
        .iter()
        .map(|request| Url::parse(request).expect("a request goes to an address"))
        .collect();
    let named: Vec<_> = urls.iter().map(scan::address).collect();
    assert_eq!(named, plan.addresses());
    if plan.authentication() == RequestAuthentication::Bearer {
        assert!(
            urls.iter()
                .all(|url| url.scheme() == "https" && url.origin() == urls[0].origin())
        );
    }
    let accepted = AcceptedWarnings::new(&[], plan.addresses()).expect("nothing is accepted");
    a_project_opens_again(&ScanProject::new(plan.clone(), true, accepted));
}

pub(super) fn a_project_opens_again(project: &ScanProject) {
    let saved = render_project(project).expect("a project is written");
    let opened = parse_project(&saved).unwrap_or_else(|error| {
        let saved = String::from_utf8_lossy(&saved);
        panic!("the saved project does not open: {error:?}\n{saved}")
    });
    let again = render_project(&opened).expect("an opened project is written");
    assert!(
        again == saved,
        "the project says something else once it is opened:\n{}\n{}",
        String::from_utf8_lossy(&saved),
        String::from_utf8_lossy(&again)
    );
}

/// Paths the user added are asked at the site, as they are written.
pub(super) fn own_paths_stay_on_the_site(paths: &OwnPaths) {
    assert!(own::valid_list(paths.as_slice()));
    for path in paths.as_slice() {
        let url = Url::parse(&format!("https://shop.example{path}")).expect("an address");
        assert_eq!(
            (url.host_str(), url.path()),
            (Some("shop.example"), &**path)
        );
    }
}

/// An address goes to a web server, carries no password, and is shown without its query.
pub(super) fn an_address_is_safe_to_ask(address: &Url) {
    assert!(matches!(address.scheme(), "http" | "https"));
    assert!(address.host_str().is_some_and(|host| !host.is_empty()));
    assert!(address.username().is_empty() && address.password().is_none());
    assert_eq!(address.fragment(), None);
    let shown = scan::address(address);
    people_can_read(&shown);
    let again = Url::parse(&shown).expect("what is shown is an address");
    assert_eq!(
        (again.origin(), again.path(), again.query()),
        (address.origin(), address.path(), None)
    );
}

/// A token fits the header it is sent in and is never written by accident.
pub(super) fn a_token_is_one_word_nobody_sees(token: &BearerToken) {
    let header = token.header();
    assert!(header.is_sensitive());
    let header = header.to_str().expect("a token is plain text");
    let word = header.strip_prefix("Bearer ").expect("a Bearer header");
    assert!(!word.is_empty() && word.bytes().all(|byte| byte.is_ascii_graphic()));
    assert_eq!(format!("{token:?}"), "BearerToken([REDACTED])");
}
