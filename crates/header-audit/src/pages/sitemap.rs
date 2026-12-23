//! One sitemap document (sitemaps.org protocol 0.9), plain or gzip-compressed, read
//! as a stream. Document type declarations and their entities are never expanded.

use crate::MAX_TARGET_BYTES;
use flate2::read::GzDecoder;
use quick_xml::{
    Reader,
    escape::resolve_predefined_entity,
    events::{BytesRef, Event},
    name::{Prefix, QName},
};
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
    let mut place = Place::default();
    loop {
        let event = xml.read_event_into(&mut buf).map_err(|error| match error {
            quick_xml::Error::Io(_) => SitemapError::Read,
            _ => SitemapError::Xml,
        })?;
        match event {
            Event::Start(start) => place.open(start.name())?,
            // An empty root element: a sitemap without entries.
            Event::Empty(empty) if place.depth == 0 => {
                return root_kind(empty.name().local_name().as_ref());
            }
            Event::Empty(empty) => {
                if let Some(kind) = place.kind
                    && place.is_loc(place.depth + 1, empty.name())
                {
                    entry(kind, None);
                }
            }
            Event::Text(text) => append(&mut place.loc, &text),
            Event::CData(data) => append(&mut place.loc, &data),
            Event::GeneralRef(reference) => place.refer(&reference),
            Event::End(_) => {
                if let Some(loc) = place.close()
                    && let Some(kind) = place.kind
                {
                    let address = loc.as_deref().map(str::trim);
                    entry(kind, address.filter(|address| !address.is_empty()));
                }
            }
            // Cut off in the middle, so the pages after it are missing.
            Event::Eof if place.depth > 0 => return Err(SitemapError::Xml),
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    place.kind.ok_or(SitemapError::NotSitemap)
}

/// Where the reader stands: the root is at depth 1, its entries at 2, their `<loc>` at 3.
#[derive(Default)]
struct Place {
    kind: Option<Kind>,
    root_prefix: Option<String>,
    depth: usize,
    in_entry: bool,
    loc: Option<Loc>,
}

impl Place {
    fn open(&mut self, name: QName) -> Result<(), SitemapError> {
        self.depth += 1;
        let (local, prefix) = name.decompose();
        match self.depth {
            1 => {
                self.kind = Some(root_kind(local.as_ref())?);
                self.root_prefix = prefix.map(|prefix| prefix.as_ref().to_owned());
            }
            2 => {
                self.in_entry = self.is_root_prefix(prefix)
                    && Some(local.as_ref()) == self.kind.map(entry_name);
            }
            depth if self.is_loc(depth, name) => self.loc = Some(Some(String::new())),
            _ => {}
        }
        Ok(())
    }

    /// Ends an element, and gives the `<loc>` when it was one.
    fn close(&mut self) -> Option<Loc> {
        let loc = (self.depth == 3).then(|| self.loc.take()).flatten();
        if self.depth == 2 {
            self.in_entry = false;
        }
        self.depth = self.depth.saturating_sub(1);
        loc
    }

    fn is_loc(&self, depth: usize, name: QName) -> bool {
        let (local, prefix) = name.decompose();
        depth == 3 && self.in_entry && local.as_ref() == "loc" && self.is_root_prefix(prefix)
    }

    fn is_root_prefix(&self, prefix: Option<Prefix>) -> bool {
        prefix.as_ref().map(AsRef::as_ref) == self.root_prefix.as_deref()
    }

    /// Adds the character a reference stands for. Any other entity makes the address
    /// unusable.
    fn refer(&mut self, reference: &BytesRef) {
        let Some(Some(value)) = &mut self.loc else {
            return;
        };
        let text = match reference.resolve_char_ref() {
            Ok(Some(character)) => Some(character.to_string()),
            Ok(None) => resolve_predefined_entity(reference).map(str::to_owned),
            Err(_) => None,
        };
        match text {
            Some(text) => value.push_str(&text),
            None => self.loc = Some(None),
        }
    }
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
