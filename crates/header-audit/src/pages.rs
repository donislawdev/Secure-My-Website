//! Pages found in a sitemap, a CSV file or a list of addresses, to choose from before
//! a scan. Finding a page does not check it: nothing found here is audited until it
//! is put in the address list of a scan. A search of a site reads robots.txt and
//! sitemaps, always without a token, within the limits below.

mod file;
mod list;
mod robots;
pub(crate) mod site;
mod sitemap;
#[cfg(test)]
mod tests;

pub use file::{parse_pages_file, read_pages_file};
pub use list::{render_url_list, save_url_list};
pub use site::{SEARCH_DEADLINE, find_on_site};

use crate::{
    MAX_TARGET_BYTES, scan,
    text::{english as t, fill},
};
use reqwest::Url;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Pages kept from one source. Later addresses are counted, not kept.
pub const MAX_FOUND_PAGES: usize = 10_000;
/// Total length of the kept addresses, so a saved list of them stays a readable
/// address list file.
pub const MAX_FOUND_BYTES: usize = 2 * 1024 * 1024;
/// Sitemaps requested in one search of a site.
pub const MAX_SITEMAP_FILES: usize = 50;
/// One sitemap after decompression, the limit of the sitemaps.org protocol.
pub const MAX_SITEMAP_BYTES: u64 = 50 * 1024 * 1024;
/// A local file of pages, compressed or not.
pub const MAX_PAGES_FILE_BYTES: usize = 50 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PageSource {
    /// The sitemaps of a site, listed in its robots.txt or at /sitemap.xml.
    Site { origin: String },
    /// The sitemap at this address, without its query, and the sitemaps it lists.
    Sitemap { address: String },
    /// A local file. Reading it sends nothing.
    #[serde(rename_all = "camelCase")]
    File {
        format: FileFormat,
        #[serde(skip_serializing_if = "Option::is_none")]
        column: Option<Column>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FileFormat {
    Sitemap,
    Csv,
    Text,
}

/// The CSV column the addresses were read from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Column {
    /// One-based.
    pub number: usize,
    /// The header of the column, when the file has a short one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FoundPage {
    /// The canonical URL a scan would request, query included.
    pub address: String,
    /// The origin and the first segment of the path, or the origin and `/` for the
    /// home page.
    pub section: String,
    /// The number of path segments. 0 is the home page.
    pub level: usize,
}

/// What the source listed but the result does not keep, and how the search went.
/// Every count above zero is shown to the user.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageNotes {
    /// Every address the source listed, kept or not.
    pub listed: usize,
    /// Listed again, possibly with another query or fragment. The first is kept.
    pub repeated: usize,
    /// Not a usable http or https address.
    pub invalid: usize,
    /// Not UTF-8 text, for example a CSV file saved in the code page of the system.
    pub not_text: usize,
    /// On another site than the one searched.
    pub other_site: usize,
    /// Listed after the page limit was reached. Not kept and not checked for repeats.
    pub over_limit: usize,
    pub sitemaps_read: usize,
    /// Sitemaps that could not be read: an error status, no answer in time, broken XML
    /// or too large.
    pub sitemaps_failed: usize,
    /// Sitemaps not requested: on another host, or listed after the search reached its
    /// limit of sitemaps, pages or time.
    pub sitemaps_skipped: usize,
    /// The address searched did not return a sitemap, so the sitemaps of its site
    /// were searched.
    pub not_sitemap: bool,
    /// The search ran out of time. The pages found until then are kept.
    pub out_of_time: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FoundPages {
    pub source: PageSource,
    /// In the order of the source.
    pub pages: Vec<FoundPage>,
    /// Positions in `pages` of the suggested sample, in the order it was picked.
    pub suggested: Vec<usize>,
    pub notes: PageNotes,
}

impl FoundPages {
    /// The addresses of the suggested pages, ready for a scan plan.
    pub fn suggested_addresses(&self) -> Vec<&str> {
        self.suggested
            .iter()
            .map(|&index| self.pages[index].address.as_str())
            .collect()
    }

    /// The sections, in the order of their first page.
    pub fn sections(&self) -> Vec<&str> {
        let mut seen = HashSet::new();
        self.pages
            .iter()
            .map(|page| page.section.as_str())
            .filter(|section| seen.insert(*section))
            .collect()
    }

    /// Each note worth telling, in the order the CLI prints them.
    pub fn shown_notes(&self) -> Vec<Note> {
        let notes = &self.notes;
        let mut shown = Vec::new();
        let mut count = |key: &'static str, value: usize| {
            if value > 0 {
                shown.push(Note::new(key).with("count", value));
            }
        };
        count("pages.noteSitemapsRead", notes.sitemaps_read);
        count("pages.noteRepeated", notes.repeated);
        count("pages.noteInvalid", notes.invalid);
        count("pages.noteNotText", notes.not_text);
        count("pages.noteOtherSite", notes.other_site);
        count("pages.noteOverLimit", notes.over_limit);
        count("pages.noteSitemapsFailed", notes.sitemaps_failed);
        count("pages.noteSitemapsSkipped", notes.sitemaps_skipped);
        if notes.not_sitemap {
            shown.push(Note::new("pages.noteNotSitemap"));
        }
        if notes.out_of_time {
            shown.push(Note::new("pages.noteOutOfTime"));
        }
        if let PageSource::File {
            column: Some(column),
            ..
        } = &self.source
        {
            shown.push(
                match &column.name {
                    Some(name) => Note::new("pages.noteColumnNamed").with("name", name),
                    None => Note::new("pages.noteColumn"),
                }
                .with("number", column.number),
            );
        }
        shown
    }

    /// One English line for each note worth telling, for the CLI and saved lists.
    pub fn note_lines(&self) -> Vec<String> {
        self.shown_notes().iter().map(Note::english).collect()
    }

    /// Some pages of the source may be missing: a sitemap failed or was not
    /// requested, the page limit was reached or the time ran out.
    pub const fn may_miss_pages(&self) -> bool {
        let notes = &self.notes;
        notes.sitemaps_failed > 0
            || notes.sitemaps_skipped > 0
            || notes.over_limit > 0
            || notes.out_of_time
    }

    /// Where the pages came from.
    pub fn source_note(&self) -> Note {
        match &self.source {
            PageSource::Site { origin } => Note::new("pages.sourceSite").with("origin", origin),
            PageSource::Sitemap { address } => {
                Note::new("pages.sourceSitemap").with("address", address)
            }
            PageSource::File { format, .. } => Note::new(match format {
                FileFormat::Sitemap => "pages.sourceSitemapFile",
                FileFormat::Csv => "pages.sourceCsvFile",
                FileFormat::Text => "pages.sourceTextFile",
            }),
        }
    }

    /// Where the pages came from, in English.
    pub fn source_text(&self) -> String {
        self.source_note().english()
    }

    /// The pages to choose from, with their texts as resource keys. `file_name` names
    /// the file they were read from.
    pub fn into_choice(self, file_name: Option<String>) -> PageChoice {
        PageChoice {
            source: self.source_note(),
            notes: self.shown_notes(),
            may_miss_pages: self.may_miss_pages(),
            pages: self.pages,
            suggested: self.suggested,
            file_name,
        }
    }

    /// The counts of the result in one English line.
    pub fn summary(&self) -> String {
        t("pages.summary")
            .replace("{pages}", &self.pages.len().to_string())
            .replace("{sections}", &self.sections().len().to_string())
            .replace("{suggested}", &self.suggested.len().to_string())
    }
}

/// Found pages to choose from, with every text about them as a resource key, so a
/// window can show them in its own language.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageChoice {
    pub pages: Vec<FoundPage>,
    /// Positions in `pages` of the suggested sample, in the order it was picked.
    pub suggested: Vec<usize>,
    pub source: Note,
    pub notes: Vec<Note>,
    pub may_miss_pages: bool,
    /// The name of the file the pages were read from, never its folder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
}

/// A text about found pages: a resource key and the values of its placeholders, so
/// the window can show it in its own language. `english` gives the CLI text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Note {
    pub key: &'static str,
    pub values: BTreeMap<&'static str, String>,
}

impl Note {
    const fn new(key: &'static str) -> Self {
        Self {
            key,
            values: BTreeMap::new(),
        }
    }

    fn with(mut self, name: &'static str, value: impl ToString) -> Self {
        self.values.insert(name, value.to_string());
        self
    }

    pub fn english(&self) -> String {
        fill(t(self.key), &self.values)
    }
}

/// Why nothing could be found. `count` fills a `{count}` in the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PagesError {
    pub key: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
}

impl From<&'static str> for PagesError {
    fn from(key: &'static str) -> Self {
        Self { key, count: None }
    }
}

impl PagesError {
    /// The message in English.
    pub fn message(&self) -> String {
        let text = t(self.key);
        match self.count {
            Some(count) => text.replace("{count}", &count.to_string()),
            None => text.to_owned(),
        }
    }
}

/// A full http or https address, as a sitemap or a CSV file must list it. A word such
/// as "Home" is never read as a host name.
pub(crate) fn absolute(text: &str) -> Option<Url> {
    let text = text.trim();
    let scheme = |prefix: &str| {
        text.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    if scheme("http://") || scheme("https://") {
        typed(text)
    } else {
        None
    }
}

/// An address as a person types it: a missing scheme means HTTPS.
pub(crate) fn typed(text: &str) -> Option<Url> {
    crate::parse_target(text)
        .ok()
        .filter(|url| url.as_str().len() <= MAX_TARGET_BYTES)
}

/// Keeps the usable addresses of one source, once each, within the limits.
pub(crate) struct Collector {
    /// For a search of a site: the addresses must be on it.
    site: Option<Url>,
    pages: Vec<FoundPage>,
    seen: HashSet<String>,
    bytes: usize,
    limit_reached: bool,
    pub(crate) notes: PageNotes,
}

impl Collector {
    pub(crate) fn new(site: Option<Url>) -> Self {
        Self {
            site,
            pages: Vec::new(),
            seen: HashSet::new(),
            bytes: 0,
            limit_reached: false,
            notes: PageNotes::default(),
        }
    }

    /// Records one listed address. `None` is an entry without a usable address.
    pub(crate) fn offer(&mut self, url: Option<Url>) {
        self.notes.listed += 1;
        let Some(url) = url else {
            self.notes.invalid += 1;
            return;
        };
        if let Some(site) = &self.site
            && !crate::redirect_allowed(site, &url)
        {
            self.notes.other_site += 1;
            return;
        }
        // A scan names an address without its query, and refuses two addresses that
        // differ only there, so only the first is kept.
        let key = scan::address(&url);
        if self.seen.contains(&key) {
            self.notes.repeated += 1;
            return;
        }
        let address = url.as_str();
        if self.pages.len() == MAX_FOUND_PAGES || self.bytes + address.len() > MAX_FOUND_BYTES {
            self.limit_reached = true;
            self.notes.over_limit += 1;
            return;
        }
        let (section, level) = section_of(&url);
        self.bytes += address.len();
        self.seen.insert(key);
        self.pages.push(FoundPage {
            address: address.to_owned(),
            section,
            level,
        });
    }

    /// Records one listed entry that is not UTF-8 text, so it cannot be read.
    pub(crate) fn not_text(&mut self) {
        self.notes.listed += 1;
        self.notes.not_text += 1;
    }

    /// True once an address was refused for the page limits.
    pub(crate) const fn limit_reached(&self) -> bool {
        self.limit_reached
    }

    pub(crate) fn finish(self, source: PageSource) -> FoundPages {
        FoundPages {
            source,
            suggested: suggest(&self.pages),
            pages: self.pages,
            notes: self.notes,
        }
    }
}

fn section_of(url: &Url) -> (String, usize) {
    let origin = url.origin().ascii_serialization();
    let mut segments = url
        .path_segments()
        .into_iter()
        .flatten()
        .filter(|segment| !segment.is_empty());
    match segments.next() {
        Some(first) => (format!("{origin}/{first}"), 1 + segments.count()),
        None => (format!("{origin}/"), 0),
    }
}

/// The suggested sample: the home page first, then for each section its first page
/// of each level, a level per round, until a scan is full. It is a starting point for
/// the user, not a claim about the templates of the site.
pub fn suggest(pages: &[FoundPage]) -> Vec<usize> {
    struct Section {
        /// (level, position of its first page), one entry per level.
        levels: Vec<(usize, usize)>,
    }
    let mut sections: Vec<Section> = Vec::new();
    let mut positions: HashMap<&str, usize> = HashMap::new();
    for (index, page) in pages.iter().enumerate() {
        let at = *positions.entry(page.section.as_str()).or_insert_with(|| {
            sections.push(Section { levels: Vec::new() });
            sections.len() - 1
        });
        let levels = &mut sections[at].levels;
        if !levels.iter().any(|(level, _)| *level == page.level) {
            levels.push((page.level, index));
        }
    }
    for section in &mut sections {
        section.levels.sort_unstable();
    }
    // A stable sort keeps the source order, with home pages first.
    sections.sort_by_key(|section| section.levels.first().is_none_or(|(level, _)| *level != 0));
    let mut picked = Vec::new();
    for round in 0.. {
        let mut any = false;
        for section in &sections {
            if let Some(&(_, index)) = section.levels.get(round) {
                any = true;
                picked.push(index);
                if picked.len() == scan::MAX_SCAN_ADDRESSES {
                    return picked;
                }
            }
        }
        if !any {
            break;
        }
    }
    picked
}
