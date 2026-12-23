//! The addresses a page links to, read from its HTML for a search for pages. A scan
//! never reads them, and nothing here requests them.
//!
//! Each link is handed on as it is read instead of kept in a list: with a long base
//! address, the links of one page could take hundreds of megabytes.

use super::{PageEnd, base::Base, not_utf8_text, text_mode, tokenize};
use html5ever::tokenizer::{Tag, TagKind, Token, TokenSink, TokenSinkResult};
use reqwest::Url;
use std::{
    cell::{Cell, RefCell},
    time::Instant,
};

/// A link to an http or https address, or one whose address cannot be read.
pub(crate) struct Link {
    pub(crate) url: Option<Url>,
    /// The page asks the browser to save what the link opens as a file.
    pub(crate) download: bool,
}

/// Reads the links in the first bytes of the page at `page`, in their order. `end` says
/// how reading those bytes ended, and the answer how reading the links did. Links that a
/// script would add are not there to read.
pub(crate) fn read(
    bytes: &[u8],
    end: PageEnd,
    page: &Url,
    deadline: Instant,
    link: &mut dyn FnMut(Link),
) -> PageEnd {
    if not_utf8_text(bytes) {
        return PageEnd::Unreadable;
    }
    let sink = LinkSink {
        base: RefCell::new(Base::new(page)),
        templates: Cell::new(0),
        link: RefCell::new(link),
    };
    let (_, read) = tokenize(bytes, deadline, sink);
    if read < bytes.len() {
        PageEnd::Limit
    } else {
        end
    }
}

struct LinkSink<'a> {
    base: RefCell<Base>,
    /// Inside template contents, which a page does not show.
    templates: Cell<u32>,
    link: RefCell<&'a mut dyn FnMut(Link)>,
}

impl LinkSink<'_> {
    fn start(&self, tag: &Tag) {
        let name: &str = &tag.name;
        if name == "template" {
            self.templates.set(self.templates.get().saturating_add(1));
        }
        if self.templates.get() > 0 {
            return;
        }
        let attribute = |wanted: &str| {
            tag.attrs
                .iter()
                .find(|attribute| &*attribute.name.local == wanted)
                .map(|attribute| &*attribute.value)
        };
        match name {
            "base" => self.base.borrow_mut().set(attribute("href")),
            "a" | "area" => {
                let href = attribute("href").unwrap_or_default().trim_ascii();
                // A place on the same page is not another page.
                if !href.is_empty() && !href.starts_with('#') {
                    self.follow(href, attribute("download").is_some());
                }
            }
            _ => {}
        }
    }

    /// Hands on a link, unless it opens something else than a page, such as a new email.
    fn follow(&self, href: &str, download: bool) {
        let url = self.base.borrow().join(href);
        if url
            .as_ref()
            .is_none_or(|url| matches!(url.scheme(), "http" | "https"))
        {
            (self.link.borrow_mut())(Link { url, download });
        }
    }
}

impl TokenSink for LinkSink<'_> {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        let Token::TagToken(tag) = token else {
            return TokenSinkResult::Continue;
        };
        match tag.kind {
            TagKind::StartTag => {
                self.start(&tag);
                text_mode(&tag.name)
            }
            TagKind::EndTag => {
                if &*tag.name == "template" {
                    self.templates.set(self.templates.get().saturating_sub(1));
                }
                TokenSinkResult::Continue
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::PARSE_BUDGET;
    use super::{Link, PageEnd, read};
    use reqwest::Url;
    use std::time::Instant;

    fn links(html: &str, page: &str) -> Vec<Link> {
        let mut found = Vec::new();
        let end = read(
            html.as_bytes(),
            PageEnd::Complete,
            &Url::parse(page).unwrap(),
            Instant::now() + PARSE_BUDGET,
            &mut |link| found.push(link),
        );
        assert_eq!(end, PageEnd::Complete);
        found
    }

    fn addresses(html: &str) -> Vec<String> {
        links(html, "https://shop.test/en/home?lang=en")
            .into_iter()
            .map(|link| {
                link.url
                    .map_or_else(|| "unreadable".to_owned(), String::from)
            })
            .collect()
    }

    #[test]
    fn links_are_read_as_a_browser_resolves_them() {
        let html = r##"<!doctype html><title><a href="/title"></title>
            <A HREF=" /login
            ">Log in</A> <a href="about">About</a> <a href="//cdn.test/x">Other</a>
            <a href="../blog/#new">Blog</a> <a href='https://other.test/?a=1&amp;b=2'>Two</a>
            <map><area href="/map"></map>
            <a href="#top">Top</a> <a href="">Here</a> <a>No address</a>
            <a href="mailto:a@shop.test">Mail</a> <a href="tel:1">Call</a>
            <a href="javascript:go()">Go</a> <a href="https://">Broken</a>"##;
        assert_eq!(
            addresses(html),
            [
                "https://shop.test/login",
                "https://shop.test/en/about",
                "https://cdn.test/x",
                "https://shop.test/blog/#new",
                "https://other.test/?a=1&b=2",
                "https://shop.test/map",
                "unreadable",
            ]
        );
    }

    #[test]
    fn what_a_page_does_not_show_has_no_links() {
        let html = r#"<!-- <a href="/comment"></a> --><script>"<a href='/script'>"</script>
            <style><a href="/style"></style><textarea><a href="/text"></textarea>
            <noscript><a href="/noscript"></a></noscript>
            <template><a href="/template"></a><template></template><a href="/two"></a></template>
            <a href="/shown"></a><plaintext><a href="/plain">"#;
        assert_eq!(addresses(html), ["https://shop.test/shown"]);
    }

    #[test]
    fn the_first_base_element_moves_relative_links() {
        let html = r#"<base target="_top"><base href="/app/"><base href="/late/">
            <a href="a"></a><template><base href="/no/"></template><a href="/b"></a>"#;
        assert_eq!(
            addresses(html),
            ["https://shop.test/app/a", "https://shop.test/b"]
        );
    }

    #[test]
    fn a_link_that_saves_a_file_says_so() {
        let found = links(
            r#"<a href="a" download>A</a><a href="b">B</a>"#,
            "https://shop.test/",
        );
        let saves: Vec<bool> = found.iter().map(|link| link.download).collect();
        assert_eq!(saves, [true, false]);
    }

    #[test]
    fn a_page_read_in_part_or_not_at_all_says_so() {
        let page = Url::parse("https://shop.test/").unwrap();
        let ends = |bytes: &[u8], end: PageEnd, deadline: Instant| {
            let mut found = 0;
            let end = read(bytes, end, &page, deadline, &mut |_| found += 1);
            (end, found)
        };
        let later = Instant::now() + PARSE_BUDGET;
        let html = br#"<a href="/a"></a>"#;
        assert_eq!(
            ends(html, PageEnd::Interrupted, later),
            (PageEnd::Interrupted, 1)
        );
        assert_eq!(
            ends(html, PageEnd::Complete, Instant::now()),
            (PageEnd::Limit, 0)
        );
        let utf16: Vec<u8> = "\u{feff}<a href=\"/a\">"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            ends(&utf16, PageEnd::Complete, later),
            (PageEnd::Unreadable, 0)
        );
    }
}
