//! The HTML of the final page, read within fixed limits.
//!
//! Pages can be very large and their content is unknown, so every limit ends in a
//! recorded result instead of silence: at most `MAX_PAGE_BYTES` are read, and the
//! tokenizer gets the text in small pieces with a time budget checked between
//! them, because html5ever compares each new attribute with every earlier one of
//! the same tag. No tree is built, so memory follows the input, not the number or
//! depth of elements. Scripts never run and nothing the page refers to is loaded.
//! The content attributes of CSP meta elements are kept for the CSP check and never
//! saved. Of the resources the page loads, `resources` keeps counts and a few
//! addresses without query strings.

mod base;
pub(crate) mod folders;
pub(crate) mod links;
mod resources;
pub(crate) mod source_maps;

pub(crate) use resources::{CodeItem, CodeKind, keep, trustworthy};
pub use resources::{
    CspLoad, ExternalCode, InsecureContent, MAX_EXAMPLES, MAX_ORIGINS, PageResource, ResourceKind,
};

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
    states::RawKind,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    io::Read,
    time::{Duration, Instant},
};

/// The most of a page that is read, 2 MiB.
pub const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// More CSP meta elements than this are not assessed.
pub(crate) const MAX_META_POLICIES: usize = 16;
const PIECE_BYTES: usize = 4096;
/// The time reading the tags of a page may take.
pub(crate) const PARSE_BUDGET: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageContent {
    /// Bytes of the page that were checked.
    pub bytes: u64,
    pub end: PageEnd,
    /// Content-Security-Policy meta elements in the head of the page.
    pub meta_policies: u8,
    /// http:// addresses the page uses, recorded for an https page that was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure: Option<InsecureContent>,
    /// Scripts and stylesheets from other origins, recorded when the page was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalCode>,
    /// How the CSP treats the scripts and stylesheets of a page that was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csp_load: Option<CspLoad>,
    /// The scripts and stylesheets themselves, for the CSP check only. Never saved.
    #[serde(skip)]
    pub(crate) code: Vec<CodeItem>,
    #[serde(skip)]
    pub(crate) code_more: bool,
    /// The referrer policy the page sets with `<meta name="referrer">`, which
    /// replaces the one of the Referrer-Policy header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referrer_meta: Option<String>,
    /// The content of `<meta name="generator">`, for the disclosure check,
    /// which keeps what it shows. Never saved here.
    #[serde(skip)]
    pub(crate) generator: Option<String>,
    /// Their content attributes, for the CSP check only. Never saved.
    #[serde(skip)]
    pub(crate) meta_values: Vec<String>,
    /// The folders of the site the page loads files from, for the exposed files
    /// check, which saves the folders it asks. Never saved here.
    #[serde(skip)]
    pub(crate) folders: folders::Folders,
    /// The source maps of the scripts the page loads from its origin, for the
    /// exposed files check, which saves the maps it asks. Never saved here.
    #[serde(skip)]
    pub(crate) source_maps: source_maps::SourceMaps,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PageEnd {
    /// The whole page was checked.
    Complete,
    /// Only the first `bytes`: the page was larger, or checking it took too long.
    Limit,
    /// Reading stopped early, for example at the time limit of the request.
    Interrupted,
    /// Compressed or UTF-16, which this check does not read.
    Unreadable,
}

impl PageContent {
    fn unreadable() -> Self {
        Self {
            bytes: 0,
            end: PageEnd::Unreadable,
            meta_policies: 0,
            insecure: None,
            external: None,
            csp_load: None,
            code: Vec::new(),
            code_more: false,
            referrer_meta: None,
            generator: None,
            meta_values: Vec::new(),
            folders: folders::Folders::default(),
            source_maps: source_maps::SourceMaps::default(),
        }
    }

    /// Whether only part of the page was checked.
    pub(crate) fn partial(&self) -> bool {
        matches!(self.end, PageEnd::Limit | PageEnd::Interrupted)
    }

    /// How much of the page was checked, then how many CSP meta elements it has.
    pub(crate) fn display_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let mut rows = vec![self.read_row(language)];
        if self.end != PageEnd::Unreadable {
            let meta = match self.meta_policies {
                0 => language.text("page.metaCspNone").to_owned(),
                count => fill(language, "page.metaCspCount", &[("count", count.into())]),
            };
            rows.push(("page.metaCsp", meta));
        }
        rows
    }

    /// How much of the page was checked, then its http:// addresses.
    pub(crate) fn mixed_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let mut rows = vec![self.read_row(language)];
        if let Some(found) = &self.insecure {
            rows.push((
                "mixed.found",
                fill(
                    language,
                    "mixed.counts",
                    &[
                        ("forms", found.forms.into()),
                        ("active", found.active.into()),
                        ("passive", found.passive.into()),
                    ],
                ),
            ));
            if !found.examples.is_empty() {
                rows.push(("mixed.examples", examples(&found.examples, language)));
            }
        }
        rows
    }

    /// How much of the page was checked, then its scripts and stylesheets from
    /// other origins.
    pub(crate) fn integrity_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let mut rows = vec![self.read_row(language)];
        if let Some(found) = &self.external {
            rows.push((
                "integrity.found",
                fill(
                    language,
                    "integrity.counts",
                    &[
                        ("total", found.total.into()),
                        ("unchecked", found.unchecked.into()),
                        ("blocked", found.blocked.into()),
                    ],
                ),
            ));
            if !found.unchecked_examples.is_empty() {
                rows.push((
                    "integrity.unchecked",
                    examples(&found.unchecked_examples, language),
                ));
            }
            if !found.blocked_examples.is_empty() {
                rows.push((
                    "integrity.blocked",
                    examples(&found.blocked_examples, language),
                ));
            }
        }
        rows
    }

    /// How much of the page was checked, what the CSP blocks and where the
    /// scripts and stylesheets come from.
    pub(crate) fn csp_load_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let mut rows = vec![self.read_row(language)];
        let Some(found) = &self.csp_load else {
            return rows;
        };
        rows.push((
            "cspLoad.found",
            fill(
                language,
                "cspLoad.counts",
                &[
                    ("found", found.found.into()),
                    ("blocked", found.blocked.into()),
                    ("inline", found.inline_blocked.into()),
                    ("reportOnly", found.report_only.into()),
                    ("uncertain", found.uncertain.into()),
                ],
            ),
        ));
        if !found.blocked_examples.is_empty() {
            rows.push((
                "cspLoad.blocked",
                examples(&found.blocked_examples, language),
            ));
        }
        if !found.report_only_examples.is_empty() {
            rows.push((
                "cspLoad.reportOnly",
                examples(&found.report_only_examples, language),
            ));
        }
        for (key, list, count) in [
            (
                "cspLoad.scriptOrigins",
                &found.script_origins,
                found.script_origin_count,
            ),
            (
                "cspLoad.styleOrigins",
                &found.style_origins,
                found.style_origin_count,
            ),
        ] {
            if list.is_empty() {
                continue;
            }
            let mut value = list.join(", ");
            let more = u64::from(count).saturating_sub(list.len() as u64);
            if more > 0 {
                value.push(' ');
                value.push_str(&fill(language, "value.andMore", &[("count", more)]));
            }
            rows.push((key, value));
        }
        rows
    }

    fn read_row(&self, language: crate::text::Language) -> (&'static str, String) {
        let bytes = [("bytes", self.bytes)];
        let read = match self.end {
            PageEnd::Complete => fill(language, "page.complete", &bytes),
            PageEnd::Limit => fill(language, "page.limit", &bytes),
            PageEnd::Interrupted => fill(language, "page.interrupted", &bytes),
            PageEnd::Unreadable => language.text("page.unreadable").to_owned(),
        };
        ("page.read", read)
    }

    /// Whether a saved record has the shape a real one has.
    pub(crate) fn valid(&self) -> bool {
        self.bytes <= MAX_PAGE_BYTES as u64
            && if self.end == PageEnd::Unreadable {
                self.bytes == 0
                    && self.meta_policies == 0
                    && self.insecure.is_none()
                    && self.external.is_none()
                    && self.csp_load.is_none()
                    && self.referrer_meta.is_none()
            } else {
                self.insecure.as_ref().is_none_or(InsecureContent::valid)
                    && self.external.as_ref().is_some_and(ExternalCode::valid)
                    && self.csp_load.as_ref().is_some_and(CspLoad::valid)
                    && self
                        .referrer_meta
                        .as_deref()
                        .is_none_or(resources::referrer_policy)
            }
    }
}

fn fill(language: crate::text::Language, key: &str, values: &[(&str, u64)]) -> String {
    let values = values
        .iter()
        .map(|(name, value)| (*name, value.to_string()))
        .collect();
    crate::text::fill(language.text(key), &values)
}

/// "http://a.test/app.js (script), http://a.test/logo.png (image)".
fn examples(list: &[PageResource], language: crate::text::Language) -> String {
    list.iter()
        .map(|example| {
            format!(
                "{} ({})",
                example.address,
                language.text(example.kind.key())
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Reads and checks the body of the final response. `compressed` is true when the
/// response declares a content encoding, which this client never asks for.
/// `page` is the address of the response, which relative addresses start from.
pub(crate) fn read(body: impl Read, compressed: bool, page: &Url) -> PageContent {
    if compressed {
        return PageContent::unreadable();
    }
    let (mut bytes, end) = first_bytes(body);
    bytes.truncate(MAX_PAGE_BYTES);
    check(&bytes, end, Instant::now() + PARSE_BUDGET, page)
}

/// The first bytes of a page and how reading them ended. One byte more than
/// `MAX_PAGE_BYTES` when the page is larger.
pub(crate) fn first_bytes(body: impl Read) -> (Vec<u8>, PageEnd) {
    let mut bytes = Vec::new();
    let end = match body.take(MAX_PAGE_BYTES as u64 + 1).read_to_end(&mut bytes) {
        Ok(_) if bytes.len() > MAX_PAGE_BYTES => PageEnd::Limit,
        Ok(_) => PageEnd::Complete,
        Err(_) => PageEnd::Interrupted,
    };
    (bytes, end)
}

/// UTF-16, which neither reader of a page reads.
fn not_utf8_text(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE])
}

fn check(bytes: &[u8], end: PageEnd, deadline: Instant, page: &Url) -> PageContent {
    if not_utf8_text(bytes) {
        return PageContent::unreadable();
    }
    let (sink, read) = tokenize(bytes, deadline, HeadSink::new(page));
    let stopped = read < bytes.len();
    let meta_values = sink.found.into_inner();
    let collected = sink.resources.into_inner().finish();
    PageContent {
        bytes: read as u64,
        end: if stopped { PageEnd::Limit } else { end },
        meta_policies: u8::try_from(sink.count.get()).unwrap_or(u8::MAX),
        insecure: collected.insecure,
        external: Some(collected.external),
        // The CSP check fills this in, once the policies are known.
        csp_load: Some(CspLoad::default()),
        code: collected.code,
        code_more: collected.code_more,
        referrer_meta: collected.referrer.map(str::to_owned),
        generator: collected.generator,
        meta_values,
        folders: collected.folders,
        source_maps: collected.source_maps,
    }
}

/// Hands the tags and text of a page to `sink` until `deadline`. Returns the sink and how
/// many bytes it has seen.
fn tokenize<S: TokenSink>(bytes: &[u8], deadline: Instant, sink: S) -> (S, usize) {
    let tokenizer = Tokenizer::new(sink, TokenizerOpts::default());
    let queue = BufferQueue::default();
    let mut offset = 0;
    while offset < bytes.len() && Instant::now() < deadline {
        let piece_end = piece_end(bytes, offset);
        // Tags and attribute names are ASCII in every ASCII-compatible encoding, so
        // a lossy UTF-8 reading finds them even on a page in another encoding.
        let text = String::from_utf8_lossy(&bytes[offset..piece_end]);
        queue.push_back(StrTendril::from_slice(&text));
        let _ = tokenizer.feed(&queue);
        offset = piece_end;
    }
    tokenizer.end();
    (tokenizer.sink, offset)
}

/// How the text after a start tag is read, as in the parser of a browser with scripting.
fn text_mode(name: &str) -> TokenSinkResult<()> {
    TokenSinkResult::RawData(match name {
        "script" => RawKind::ScriptData,
        "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => RawKind::Rawtext,
        "title" | "textarea" => RawKind::Rcdata,
        "plaintext" => return TokenSinkResult::Plaintext,
        _ => return TokenSinkResult::Continue,
    })
}

/// The end of the piece that starts at `offset`, moved back so that it does not
/// split a UTF-8 sequence.
fn piece_end(bytes: &[u8], offset: usize) -> usize {
    let end = (offset + PIECE_BYTES).min(bytes.len());
    (end.saturating_sub(3).max(offset + 1)..=end)
        .rev()
        .find(|&at| at == bytes.len() || bytes[at] & 0xC0 != 0x80)
        .unwrap_or(end)
}

/// Elements the HTML parser keeps in the head. Any other start tag ends it.
const HEAD_ELEMENTS: [&str; 13] = [
    "html", "head", "base", "basefont", "bgsound", "link", "meta", "noframes", "script", "style",
    "template", "title", "noscript",
];

/// Follows the HTML parser only as far as needed to tell whether a meta element
/// is a child of the head. When in doubt the head ends: a missed meta element
/// keeps the result a header-only audit gives, while a wrongly counted one would
/// report a policy that browsers do not apply. Every start tag outside template
/// contents also goes to the resource collector.
struct HeadSink {
    resources: RefCell<resources::Collector>,
    body: Cell<bool>,
    /// Inside the text of a script, style, title or similar element.
    raw: Cell<bool>,
    /// Inside template contents, which are not children of the head.
    templates: Cell<u32>,
    count: Cell<u32>,
    found: RefCell<Vec<String>>,
}

impl HeadSink {
    fn new(page: &Url) -> Self {
        Self {
            resources: RefCell::new(resources::Collector::new(page)),
            body: Cell::new(false),
            raw: Cell::new(false),
            templates: Cell::new(0),
            count: Cell::new(0),
            found: RefCell::new(Vec::new()),
        }
    }

    fn in_head(&self) -> bool {
        !self.body.get() && !self.raw.get() && self.templates.get() == 0
    }

    fn start(&self, tag: &Tag) -> TokenSinkResult<()> {
        let name: &str = &tag.name;
        if name == "template" {
            self.templates.set(self.templates.get().saturating_add(1));
        } else if self.templates.get() == 0 {
            // Template contents are inert: browsers load nothing from them.
            self.resources.borrow_mut().start(tag, self.count.get());
        }
        if name != "template" && self.in_head() {
            if name == "meta" {
                self.meta(tag);
            } else if !HEAD_ELEMENTS.contains(&name) {
                self.body.set(true);
            }
        }
        let mode = text_mode(name);
        if !matches!(mode, TokenSinkResult::Continue) {
            self.raw.set(true);
        }
        mode
    }

    fn end(&self, tag: &Tag) {
        // In raw text only the end tag of the element is a tag.
        if self.raw.replace(false) {
            self.resources.borrow_mut().end_raw();
        }
        match &*tag.name {
            "template" => self.templates.set(self.templates.get().saturating_sub(1)),
            "body" | "html" | "br" if self.templates.get() == 0 => self.body.set(true),
            _ => {}
        }
    }

    fn meta(&self, tag: &Tag) {
        let attribute = |wanted: &str| {
            tag.attrs
                .iter()
                .find(|attribute| &*attribute.name.local == wanted)
                .map(|attribute| &attribute.value)
        };
        let csp = attribute("http-equiv")
            .is_some_and(|value| value.eq_ignore_ascii_case("content-security-policy"));
        let Some(content) = attribute("content").filter(|value| csp && !value.is_empty()) else {
            return;
        };
        self.count.set(self.count.get().saturating_add(1));
        let mut found = self.found.borrow_mut();
        // One more than the limit, so the CSP check can say there are too many.
        if found.len() <= MAX_META_POLICIES {
            found.push(content.to_string());
        }
    }
}

impl TokenSink for HeadSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        match token {
            Token::TagToken(tag) => match tag.kind {
                TagKind::StartTag => return self.start(&tag),
                TagKind::EndTag => self.end(&tag),
            },
            Token::CharacterTokens(text) if self.in_head() => {
                if text
                    .chars()
                    .any(|c| !matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' '))
                {
                    self.body.set(true);
                }
            }
            Token::NullCharacterToken if self.in_head() => self.body.set(true),
            Token::CharacterTokens(_) | Token::NullCharacterToken if self.raw.get() => {
                self.resources.borrow_mut().text();
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ExternalCode, InsecureContent, MAX_PAGE_BYTES, PARSE_BUDGET, PageContent, PageEnd,
        PageResource, ResourceKind,
    };
    use reqwest::Url;
    use std::{
        io::{self, Read},
        time::Instant,
    };

    const CSP: &str = r#"<meta http-equiv="Content-Security-Policy" content="script-src 'self'">"#;

    fn read(body: impl Read, compressed: bool) -> PageContent {
        super::read(body, compressed, &Url::parse("https://shop.test/").unwrap())
    }

    fn check(bytes: &[u8], end: PageEnd, deadline: Instant) -> PageContent {
        super::check(
            bytes,
            end,
            deadline,
            &Url::parse("https://shop.test/").unwrap(),
        )
    }

    fn page(html: &str, address: &str) -> PageContent {
        let url = Url::parse(address).unwrap();
        super::check(
            html.as_bytes(),
            PageEnd::Complete,
            Instant::now() + PARSE_BUDGET,
            &url,
        )
    }

    #[test]
    fn insecure_addresses_are_counted_by_what_they_load_and_links_are_not() {
        let html = r#"<!doctype html><html><head>
            <link rel="stylesheet" href="http://cdn.test/a.css?v=private-canary">
            <link rel="canonical" href="http://shop.test/">
            <script src="http://cdn.test/a.js"></script>
            <script type="text/plain" src="http://cdn.test/data.txt"></script>
            </head><body>
            <a href="http://other.test/">link</a>
            <iframe src="http://video.test/embed"></iframe>
            <object data="http://shop.test/x.swf"></object><embed src="http://shop.test/y">
            <img src="http://img.test/a.png" srcset="http://img.test/b.png 2x, https://img.test/c.png 3x,http://img.test/d,e.png 4x">
            <picture><source srcset="http://img.test/e.webp"></picture>
            <video src="http://media.test/v.mp4" poster="http://img.test/p.jpg"><track src="http://media.test/t.vtt"></video>
            <audio src="http://localhost/a.mp3"></audio>
            <img src="http://127.0.0.1/x.png"><img src="http://[::1]/x.png"><img src="http://app.LOCALHOST/x.png">
            <img src="data:image/png;base64,AAAA"><img src="">
            <form action="http://shop.test/login"></form>
            <form action="http://other.test/send"><button formaction="http://shop.test/b"></button><input formaction="http://other.test/c"></form>
            <form action="/search"></form>
            <template><script src="http://cdn.test/template.js"></script></template>
            <noscript><img src="http://img.test/noscript.png"></noscript>
            </body></html>"#;
        let found = page(html, "https://shop.test/").insecure.unwrap();
        assert_eq!(
            (
                found.forms,
                found.forms_other_host,
                found.active,
                found.passive
            ),
            (4, 2, 5, 7)
        );
        let kinds: Vec<_> = found.examples.iter().map(|example| example.kind).collect();
        assert_eq!(
            kinds,
            [
                ResourceKind::Style,
                ResourceKind::Script,
                ResourceKind::Frame,
                ResourceKind::Object,
                ResourceKind::Object
            ]
        );
        assert_eq!(found.examples[0].address, "http://cdn.test/a.css");
        assert!(found.valid());
        // A page over http has nothing to mix.
        assert_eq!(page(html, "http://shop.test/").insecure, None);
    }

    #[test]
    fn scripts_and_styles_are_collected_with_their_position_and_nonce() {
        use super::CodeKind::{Script, Style};
        let html = r#"<head>
            <script src="/a.js" nonce="n1"></script>
            <script>run()</script>
            <script></script>
            <script type="application/ld+json">{}</script>
            <style>p{}</style>
            <style type="text/less">p{}</style>
            <meta http-equiv="Content-Security-Policy" content="script-src 'self'">
            <link rel="stylesheet" href="https://cdn.test/s.css">
            <template><script>inert()</script></template>
            </head><body><script>never_closed()"#;
        let page = page(html, "https://shop.test/");
        let found: Vec<_> = page
            .code
            .iter()
            .map(|item| {
                (
                    item.kind,
                    item.url.as_ref().map(Url::as_str),
                    item.nonce.as_deref(),
                    item.meta_before,
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (Script, Some("https://shop.test/a.js"), Some("n1"), 0),
                (Script, None, None, 0),
                (Style, None, None, 0),
                (Style, Some("https://cdn.test/s.css"), None, 1),
            ]
        );
        assert!(!page.code_more);
        let many = "<script>x()</script>".repeat(super::resources::MAX_CODE_ITEMS + 1);
        let page = super::check(
            many.as_bytes(),
            PageEnd::Complete,
            Instant::now() + PARSE_BUDGET * 4,
            &Url::parse("https://shop.test/").unwrap(),
        );
        assert_eq!(
            (page.code.len(), page.code_more),
            (super::resources::MAX_CODE_ITEMS, true)
        );
    }

    #[test]
    fn referrer_and_generator_meta_elements_are_read_as_the_html_standard_says() {
        let read = |html: &str| page(html, "https://shop.test/");
        // The last valid policy wins, anywhere in the document. Legacy names map.
        let found = read(
            r#"<head><meta name="Referrer" content="unsafe-url"><meta name="generator" content=" WordPress 6.1 "></head>
            <body><meta name="referrer" content="NEVER"><meta name="referrer" content="bogus">
            <meta name="generator" content="Other 1.0"><template><meta name="referrer" content="always"></template>"#,
        );
        assert_eq!(found.referrer_meta.as_deref(), Some("no-referrer"));
        assert_eq!(found.generator.as_deref(), Some("WordPress 6.1"));
        assert!(found.valid());
        for (content, expected) in [
            ("default", Some("strict-origin-when-cross-origin")),
            ("always", Some("unsafe-url")),
            ("origin-when-crossorigin", Some("origin-when-cross-origin")),
            (" no-referrer", None),
            ("", None),
        ] {
            let html = format!(r#"<meta name="referrer" content="{content}">"#);
            assert_eq!(read(&html).referrer_meta.as_deref(), expected, "{content}");
        }
        let mut broken = found;
        broken.referrer_meta = Some("never".into());
        assert!(!broken.valid());
    }

    #[test]
    fn the_first_base_address_resolves_what_comes_after_it() {
        let html = r#"<img src="before.png"><base href="http://cdn.test/"><base href="https://other.test/"><img src="after.png">"#;
        let found = page(html, "https://shop.test/").insecure.unwrap();
        assert_eq!(found.passive, 1);
        assert_eq!(found.examples[0].address, "http://cdn.test/after.png");
        let many = "<img src=http://img.test/a.png>".repeat(6);
        let found = page(&many, "https://shop.test/").insecure.unwrap();
        assert_eq!((found.passive, found.examples.len()), (6, 5));
    }

    #[test]
    fn external_code_needs_a_checked_integrity_value_and_cors() {
        let html = r#"
            <script src="https://cdn.test/a.js"></script>
            <script src="https://cdn.test/b.js" integrity="sha384-abc+/="></script>
            <script src="https://cdn.test/c.js" integrity="sha384-abc?opt" crossorigin></script>
            <script type="module" src="https://cdn.test/d.js" integrity="sha256-abc"></script>
            <script src="https://cdn.test/e.js" integrity="md5-abc" crossorigin="anonymous"></script>
            <script src="https://cdn.test/f.js" integrity="SHA384-abc" crossorigin></script>
            <link rel="stylesheet" href="https://fonts.test/f.css">
            <link rel="preload" as="style" href="https://fonts.test/p.css">
            <script src="/own.js"></script><script src="https://shop.test/own2.js"></script>
            <script src="https://shop.test:8443/x.js"></script>
            <script type="application/ld+json" src="https://cdn.test/ld.json"></script>"#;
        let found = page(html, "https://shop.test/").external.unwrap();
        assert_eq!((found.total, found.unchecked, found.blocked), (8, 5, 1));
        let unchecked: Vec<_> = found
            .unchecked_examples
            .iter()
            .map(|example| example.address.as_str())
            .collect();
        assert_eq!(
            unchecked,
            [
                "https://cdn.test/a.js",
                "https://cdn.test/e.js",
                "https://cdn.test/f.js",
                "https://fonts.test/f.css",
                "https://shop.test:8443/x.js"
            ]
        );
        assert_eq!(found.blocked_examples[0].address, "https://cdn.test/b.js");
        assert!(found.valid());
    }

    #[test]
    fn saved_resource_records_with_an_impossible_shape_are_rejected() {
        let example = |kind, address: &str| PageResource {
            kind,
            address: address.into(),
        };
        let insecure = |forms, other, examples| InsecureContent {
            forms,
            forms_other_host: other,
            active: 1,
            passive: 1,
            examples,
        };
        for broken in [
            insecure(1, 2, Vec::new()),
            insecure(0, 0, vec![example(ResourceKind::Form, "http://shop.test/")]),
            insecure(
                1,
                0,
                vec![example(ResourceKind::Image, "https://shop.test/a.png")],
            ),
            insecure(
                1,
                0,
                vec![example(ResourceKind::Image, "http://localhost/a.png")],
            ),
            insecure(
                1,
                0,
                vec![example(ResourceKind::Image, "http://shop.test/a?b=1")],
            ),
            insecure(
                9,
                0,
                vec![example(ResourceKind::Image, "http://shop.test/a"); 6],
            ),
        ] {
            assert!(!broken.valid(), "{broken:?}");
        }
        let external = |total, examples| ExternalCode {
            total,
            unchecked: 1,
            blocked: 1,
            unchecked_examples: examples,
            blocked_examples: Vec::new(),
        };
        assert!(!external(1, Vec::new()).valid());
        assert!(
            !external(
                2,
                vec![example(ResourceKind::Image, "https://cdn.test/a.png")]
            )
            .valid()
        );
        assert!(
            external(
                2,
                vec![example(ResourceKind::Script, "https://cdn.test/a.js")]
            )
            .valid()
        );
        let mut unreadable = read(CSP.as_bytes(), true);
        assert!(unreadable.valid());
        unreadable.external = Some(ExternalCode::default());
        assert!(!unreadable.valid());
    }

    fn found(html: &str) -> Vec<String> {
        check(
            html.as_bytes(),
            PageEnd::Complete,
            Instant::now() + PARSE_BUDGET,
        )
        .meta_values
    }

    #[test]
    fn only_meta_elements_the_parser_puts_in_the_head_count() {
        let counted = [
            format!("{CSP}<html><body>x"),
            format!("<!doctype html><html><head><title>Shop</title>{CSP}</head><body>"),
            format!("<!-- note -->\n<html>\n<head>\n<link rel=icon href=/i>{CSP}"),
            format!("<head></head>{CSP}<body>"),
            format!("<head><script>if (a < b) {{}}</script><style>p{{}}</style>{CSP}"),
            format!("<head><noscript><p>Enable scripts</p></noscript>{CSP}"),
            r#"<META HTTP-EQUIV="content-security-policy" CONTENT="script-src 'none'">"#.into(),
        ];
        for html in &counted {
            assert_eq!(found(html).len(), 1, "{html}");
        }
        let ignored = [
            format!("<body>{CSP}"),
            format!("<head><div></div>{CSP}"),
            format!("<head>Text{CSP}"),
            format!("<head></body>{CSP}"),
            format!("<head><template><div></div>{CSP}</template>"),
            format!("<head><title>{CSP}</title>"),
            format!("<head><script>document.write('{CSP}')</script>"),
            format!("<head><noscript>{CSP}</noscript>"),
            format!("<head><textarea>{CSP}</textarea>"),
            format!("<plaintext>{CSP}"),
            r#"<meta http-equiv="Content-Security-Policy-Report-Only" content="script-src 'none'">"#
                .into(),
            r#"<meta http-equiv="Content-Security-Policy" content="">"#.into(),
            r#"<meta http-equiv="Content-Security-Policy">"#.into(),
            r#"<meta name="Content-Security-Policy" content="script-src 'none'">"#.into(),
        ];
        for html in &ignored {
            assert_eq!(found(html), Vec::<String>::new(), "{html}");
        }
        // After template contents the head goes on.
        assert_eq!(
            found(&format!("<head><template><div></div></template>{CSP}")).len(),
            1
        );
    }

    #[test]
    fn the_content_is_kept_as_written_and_counted_past_the_limit() {
        assert_eq!(found(CSP), ["script-src 'self'"]);
        let many = CSP.repeat(40);
        let page = check(
            many.as_bytes(),
            PageEnd::Complete,
            Instant::now() + PARSE_BUDGET,
        );
        assert_eq!(page.meta_policies, 40);
        assert_eq!(page.meta_values.len(), 17);
    }

    #[test]
    fn reading_stops_at_the_size_limit_and_reports_how_it_ended() {
        let exact = vec![b' '; MAX_PAGE_BYTES];
        let page = read(exact.as_slice(), false);
        assert_eq!(
            (page.bytes, page.end),
            (MAX_PAGE_BYTES as u64, PageEnd::Complete)
        );
        let larger = vec![b' '; MAX_PAGE_BYTES + 1];
        let page = read(larger.as_slice(), false);
        assert_eq!(
            (page.bytes, page.end),
            (MAX_PAGE_BYTES as u64, PageEnd::Limit)
        );
        // Canary for the time budget: a deadline already passed checks nothing.
        let page = check(CSP.as_bytes(), PageEnd::Complete, Instant::now());
        assert_eq!(
            (page.bytes, page.end, page.meta_policies),
            (0, PageEnd::Limit, 0)
        );
        assert_eq!(read(CSP.as_bytes(), true).end, PageEnd::Unreadable);
        let utf16 = [0xFF, 0xFE, b'<', 0, b'm', 0];
        let page = read(utf16.as_slice(), false);
        assert_eq!((page.bytes, page.end), (0, PageEnd::Unreadable));
        assert!(page.valid());
    }

    /// Gives some bytes, then fails, as a connection that times out does.
    struct Broken(&'static [u8]);

    impl Read for Broken {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "time limit"));
            }
            let count = self.0.len().min(buffer.len());
            buffer[..count].copy_from_slice(&self.0[..count]);
            self.0 = &self.0[count..];
            Ok(count)
        }
    }

    #[test]
    fn what_arrived_before_an_error_is_still_checked() {
        let page = read(Broken(CSP.as_bytes()), false);
        assert_eq!(page.end, PageEnd::Interrupted);
        assert_eq!(page.meta_policies, 1);
        assert_eq!(page.bytes, CSP.len() as u64);
    }

    /// Serves one response to every connection.
    fn server(response: Vec<u8>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut request = [0; 4096];
                let _ = io::Read::read(&mut stream, &mut request);
                let _ = io::Write::write_all(&mut stream, &response);
            }
        });
        format!("http://{address}/")
    }

    fn html_response(extra: &str, body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[test]
    fn a_real_audit_reads_the_page_and_judges_its_meta_policy() {
        let page = format!(
            "<!doctype html><html><head>{CSP}</head><body>Shop<script>x()</script></body></html>"
        );
        let address = server(html_response("", page.as_bytes()));
        let report = crate::inspect(&address, None, false).unwrap();
        let csp = report.findings.iter().find(|f| f.id == "csp").unwrap();
        assert_ne!(csp.detail_key, "detail.cspMissing");
        // The meta policy allows only 'self', so the inline script after it is blocked.
        let load = report.findings.iter().find(|f| f.id == "cspload").unwrap();
        assert_eq!(load.detail_key, "detail.cspLoadBlocked");
        let saved = report
            .settings
            .page
            .as_ref()
            .unwrap()
            .csp_load
            .as_ref()
            .unwrap();
        assert_eq!(
            (saved.found, saved.blocked, saved.inline_blocked),
            (1, 1, 1)
        );
        let saved = report.settings.page.as_ref().unwrap();
        assert_eq!(
            (saved.bytes, saved.end, saved.meta_policies),
            (page.len() as u64, PageEnd::Complete, 1)
        );
        // The policy text is judged, never saved.
        let json = serde_json::to_string(&report.settings.page).unwrap();
        assert!(!json.contains("script-src"));

        let compressed = server(html_response("Content-Encoding: gzip\r\n", page.as_bytes()));
        let report = crate::inspect(&compressed, None, false).unwrap();
        assert_eq!(report.settings.page.unwrap().end, PageEnd::Unreadable);
        let csp = report.findings.iter().find(|f| f.id == "csp").unwrap();
        assert_eq!(csp.detail_key, "detail.cspMissing");

        let huge = format!(
            "<html><head>{CSP}</head><body>{}",
            "x".repeat(MAX_PAGE_BYTES)
        );
        let report =
            crate::inspect(&server(html_response("", huge.as_bytes())), None, false).unwrap();
        let saved = report.settings.page.unwrap();
        assert_eq!((saved.end, saved.meta_policies), (PageEnd::Limit, 1));
    }

    #[test]
    fn hostile_pages_end_within_the_budget() {
        // One tag with hundreds of thousands of different attributes: html5ever
        // compares each attribute with all earlier ones of the tag.
        let mut attributes = String::from("<div");
        let mut index = 0;
        while attributes.len() < MAX_PAGE_BYTES - 16 {
            attributes.push_str(&format!(" a{index}"));
            index += 1;
        }
        // A million nested elements and a split multi-byte character at every piece.
        let nested = "<b>".repeat(MAX_PAGE_BYTES / 3);
        let accents = "\u{0105}".repeat(MAX_PAGE_BYTES / 2);
        for page in [attributes, nested, accents] {
            let start = Instant::now();
            let result = read(page.as_bytes(), false);
            assert!(start.elapsed() < PARSE_BUDGET * 4, "{:?}", start.elapsed());
            assert!(matches!(result.end, PageEnd::Complete | PageEnd::Limit));
            assert!(result.bytes <= MAX_PAGE_BYTES as u64);
        }
    }
}
