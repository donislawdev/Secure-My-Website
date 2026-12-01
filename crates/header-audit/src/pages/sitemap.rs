//! One sitemap document (sitemaps.org protocol 0.9), plain or gzip-compressed, read
//! as a stream. Document type declarations and their entities are never expanded.

use crate::MAX_TARGET_BYTES;
use flate2::read::GzDecoder;
use quick_xml::{Reader, escape::resolve_predefined_entity, events::Event};
use std::io::{self, BufRead, BufReader, Read};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A `urlset`: each entry is a page.
    Pages,
    /// A `sitemapindex`: each entry is another sitemap.
    Index,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SitemapError {
    /// Well-formed so far, but the root is not `urlset` or `sitemapindex`.
    NotSitemap,
    Xml,
    TooLarge,
    /// The bytes could not be read, for example the connection broke.
    Read,
}

impl SitemapError {
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::NotSitemap => "pages.notSitemap",
            Self::Xml | Self::Read => "pages.xml",
            Self::TooLarge => "pages.size",
        }
    }
}

const GZIP: [u8; 2] = [0x1f, 0x8b];
const BOM: [u8; 3] = [0xef, 0xbb, 0xbf];

/// Reads a sitemap of at most `limit` bytes after decompression. `entry` gets the
/// address of each `<loc>` of a `<url>` or `<sitemap>`, or `None` when it is empty,
/// too long or uses an entity that is not predefined.
pub(crate) fn read(
    body: impl Read,
    limit: u64,
    entry: &mut dyn FnMut(Kind, Option<&str>),
) -> Result<Kind, SitemapError> {
    let mut source = BufReader::new(body);
    let compressed = source
        .fill_buf()
        .map_err(|_| SitemapError::Read)?
        .starts_with(&GZIP);
    let inner: Box<dyn Read + '_> = if compressed {
        Box::new(GzDecoder::new(source))
    } else {
        Box::new(source)
    };
    let mut text = BufReader::new(Counted {
        inner: inner.take(limit + 1),
        read: 0,
    });
    if text
        .fill_buf()
        .map_err(|_| SitemapError::Read)?
        .starts_with(&BOM)
    {
        text.consume(BOM.len());
    }
    let mut xml = Reader::from_reader(text);
    let result = parse(&mut xml, entry);
    // A document cut at the limit may still parse, so the size decides first.
    if xml.get_ref().get_ref().read > limit {
        return Err(SitemapError::TooLarge);
    }
    result
}

struct Counted<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        self.read += count as u64;
        Ok(count)
    }
}

/// The `<loc>` being read: its text so far, or `None` once it is unusable.
type Loc = Option<String>;

fn parse<R: BufRead>(
    xml: &mut Reader<R>,
    entry: &mut dyn FnMut(Kind, Option<&str>),
) -> Result<Kind, SitemapError> {
    let mut buf = Vec::new();
    let mut kind = None;
    let mut root_prefix: Option<String> = None;
    let mut depth = 0usize;
    let mut in_entry = false;
    let mut loc: Option<Loc> = None;
    loop {
        let event = xml.read_event_into(&mut buf).map_err(|error| match error {
            quick_xml::Error::Io(_) => SitemapError::Read,
            _ => SitemapError::Xml,
        })?;
        match event {
            Event::Start(start) => {
                depth += 1;
                let (local, prefix) = start.name().decompose();
                let prefix = prefix.map(|prefix| prefix.as_ref().to_owned());
                match depth {
                    1 => {
                        kind = Some(root_kind(local.as_ref())?);
                        root_prefix = prefix;
                    }
                    2 => {
                        in_entry =
                            prefix == root_prefix && Some(local.as_ref()) == kind.map(entry_name);
                    }
                    3 if in_entry && prefix == root_prefix && local.as_ref() == "loc" => {
                        loc = Some(Some(String::new()));
                    }
                    _ => {}
                }
            }
            Event::Empty(empty) => {
                let (local, prefix) = empty.name().decompose();
                let prefix = prefix.map(|prefix| prefix.as_ref().to_owned());
                if depth == 0 {
                    // An empty root element: a sitemap without entries.
                    return root_kind(local.as_ref());
                }
                if depth == 2
                    && in_entry
                    && prefix == root_prefix
                    && local.as_ref() == "loc"
                    && let Some(kind) = kind
                {
                    entry(kind, None);
                }
            }
            Event::Text(text) => append(&mut loc, &text),
            Event::CData(data) => append(&mut loc, &data),
            Event::GeneralRef(reference) => {
                if let Some(Some(value)) = &mut loc {
                    match reference.resolve_char_ref() {
                        Ok(Some(ch)) => value.push(ch),
                        Ok(None) => match resolve_predefined_entity(&reference) {
                            Some(text) => value.push_str(text),
                            None => loc = Some(None),
                        },
                        Err(_) => loc = Some(None),
                    }
                }
            }
            Event::End(_) => {
                if depth == 3
                    && let Some(value) = loc.take()
                    && let Some(kind) = kind
                {
                    entry(
                        kind,
                        value.as_deref().map(str::trim).filter(|v| !v.is_empty()),
                    );
                }
                if depth == 2 {
                    in_entry = false;
                }
                depth = depth.saturating_sub(1);
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    kind.ok_or(SitemapError::NotSitemap)
}

fn root_kind(name: &str) -> Result<Kind, SitemapError> {
    match name {
        "urlset" => Ok(Kind::Pages),
        "sitemapindex" => Ok(Kind::Index),
        _ => Err(SitemapError::NotSitemap),
    }
}

const fn entry_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Pages => "url",
        Kind::Index => "sitemap",
    }
}

fn append(loc: &mut Option<Loc>, text: &str) {
    if let Some(Some(value)) = loc {
        if value.len() + text.len() > MAX_TARGET_BYTES {
            *loc = Some(None);
        } else {
            value.push_str(text);
        }
    }
}
