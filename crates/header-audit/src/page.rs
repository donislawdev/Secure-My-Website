//! The HTML of the final page, read within fixed limits.
//!
//! Pages can be very large and their content is unknown, so every limit ends in a
//! recorded result instead of silence: at most `MAX_PAGE_BYTES` are read, and the
//! tokenizer gets the text in small pieces with a time budget checked between
//! them, because html5ever compares each new attribute with every earlier one of
//! the same tag. No tree is built, so memory follows the input, not the number or
//! depth of elements. Scripts never run and nothing the page refers to is loaded.
//! Only the content attributes of CSP meta elements are kept, for the CSP check,
//! and they are never saved.

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
    states::RawKind,
};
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
const PARSE_BUDGET: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageContent {
    /// Bytes of the page that were checked.
    pub bytes: u64,
    pub end: PageEnd,
    /// Content-Security-Policy meta elements in the head of the page.
    pub meta_policies: u8,
    /// Their content attributes, for the CSP check only. Never saved.
    #[serde(skip)]
    pub(crate) meta_values: Vec<String>,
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
            meta_values: Vec::new(),
        }
    }

    /// How much of the page was checked, then how many CSP meta elements it has.
    pub(crate) fn display_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let fill = |key: &str, name: &str, value: String| {
            crate::text::fill(
                language.text(key),
                &std::collections::BTreeMap::from([(name, value)]),
            )
        };
        let bytes = self.bytes.to_string();
        let read = match self.end {
            PageEnd::Complete => fill("page.complete", "bytes", bytes),
            PageEnd::Limit => fill("page.limit", "bytes", bytes),
            PageEnd::Interrupted => fill("page.interrupted", "bytes", bytes),
            PageEnd::Unreadable => language.text("page.unreadable").to_owned(),
        };
        let mut rows = vec![("page.read", read)];
        if self.end != PageEnd::Unreadable {
            let meta = match self.meta_policies {
                0 => language.text("page.metaCspNone").to_owned(),
                count => fill("page.metaCspCount", "count", count.to_string()),
            };
            rows.push(("page.metaCsp", meta));
        }
        rows
    }

    /// Whether a saved record has the shape a real one has.
    pub(crate) fn valid(&self) -> bool {
        self.bytes <= MAX_PAGE_BYTES as u64
            && (self.end != PageEnd::Unreadable || (self.bytes == 0 && self.meta_policies == 0))
    }
}

/// Reads and checks the body of the final response. `compressed` is true when the
/// response declares a content encoding, which this client never asks for.
pub(crate) fn read(body: impl Read, compressed: bool) -> PageContent {
    if compressed {
        return PageContent::unreadable();
    }
    let mut bytes = Vec::new();
    let end = match body.take(MAX_PAGE_BYTES as u64 + 1).read_to_end(&mut bytes) {
        Ok(_) if bytes.len() > MAX_PAGE_BYTES => PageEnd::Limit,
        Ok(_) => PageEnd::Complete,
        Err(_) => PageEnd::Interrupted,
    };
    bytes.truncate(MAX_PAGE_BYTES);
    check(&bytes, end, Instant::now() + PARSE_BUDGET)
}

fn check(bytes: &[u8], end: PageEnd, deadline: Instant) -> PageContent {
    if bytes.starts_with(&[0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE]) {
        return PageContent::unreadable();
    }
    let tokenizer = Tokenizer::new(HeadSink::default(), TokenizerOpts::default());
    let queue = BufferQueue::default();
    let mut offset = 0;
    let mut stopped = false;
    while offset < bytes.len() {
        if Instant::now() >= deadline {
            stopped = true;
            break;
        }
        let piece_end = piece_end(bytes, offset);
        // Tags and attribute names are ASCII in every ASCII-compatible encoding, so
        // a lossy UTF-8 reading finds them even on a page in another encoding.
        let text = String::from_utf8_lossy(&bytes[offset..piece_end]);
        queue.push_back(StrTendril::from_slice(&text));
        let _ = tokenizer.feed(&queue);
        offset = piece_end;
    }
    tokenizer.end();
    let sink = tokenizer.sink;
    let meta_values = sink.found.into_inner();
    PageContent {
        bytes: offset as u64,
        end: if stopped { PageEnd::Limit } else { end },
        meta_policies: u8::try_from(sink.count.get()).unwrap_or(u8::MAX),
        meta_values,
    }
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
/// report a policy that browsers do not apply.
#[derive(Default)]
struct HeadSink {
    body: Cell<bool>,
    /// Inside the text of a script, style, title or similar element.
    raw: Cell<bool>,
    /// Inside template contents, which are not children of the head.
    templates: Cell<u32>,
    count: Cell<u32>,
    found: RefCell<Vec<String>>,
}

impl HeadSink {
    fn in_head(&self) -> bool {
        !self.body.get() && !self.raw.get() && self.templates.get() == 0
    }

    fn start(&self, tag: &Tag) -> TokenSinkResult<()> {
        let name: &str = &tag.name;
        if name == "template" {
            self.templates.set(self.templates.get().saturating_add(1));
        } else if self.in_head() {
            if name == "meta" {
                self.meta(tag);
            } else if !HEAD_ELEMENTS.contains(&name) {
                self.body.set(true);
            }
        }
        // The same switches the parser of a browser with scripting makes.
        let kind = match name {
            "script" => RawKind::ScriptData,
            "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => RawKind::Rawtext,
            "title" | "textarea" => RawKind::Rcdata,
            "plaintext" => {
                self.raw.set(true);
                return TokenSinkResult::Plaintext;
            }
            _ => return TokenSinkResult::Continue,
        };
        self.raw.set(true);
        TokenSinkResult::RawData(kind)
    }

    fn end(&self, tag: &Tag) {
        // In raw text only the end tag of the element is a tag.
        self.raw.set(false);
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
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_PAGE_BYTES, PARSE_BUDGET, PageEnd, check, read};
    use std::{
        io::{self, Read},
        time::Instant,
    };

    const CSP: &str = r#"<meta http-equiv="Content-Security-Policy" content="script-src 'self'">"#;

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
        let page = format!("<!doctype html><html><head>{CSP}</head><body>Shop</body></html>");
        let address = server(html_response("", page.as_bytes()));
        let report = crate::inspect(&address, None, false).unwrap();
        let csp = report.findings.iter().find(|f| f.id == "csp").unwrap();
        assert_ne!(csp.detail_key, "detail.cspMissing");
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
