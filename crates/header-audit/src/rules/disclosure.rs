//! Response headers that name the server software, its version or a component
//! behind it. The names come from the OWASP Secure Headers Project list of
//! headers to remove, kept in resources/disclosure-headers.json.
//!
//! The last entry of that list, `<meta name="generator">`, is the generator
//! meta element of the page. No header can have that name, because a field name
//! has no spaces or quotes, so it never matches a header.
//!
//! RFC 9110 section 10.2.4 asks servers not to send needlessly fine-grained
//! detail. A version alone does not show that a flaw is present, because fixes
//! are often applied without changing it, so this check never warns.

#[cfg(test)]
mod tests;

use super::finding;
use crate::{Finding, ObservedSettings, Status, text::Language};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Records kept in a report. Fields beyond it still count toward the result.
pub const MAX_RECORDS: usize = 24;
/// Bytes of values kept in a report.
pub const MAX_TEXT_BYTES: usize = 2048;
/// The longest value a report shows.
pub const MAX_VALUE_BYTES: usize = 256;
/// Distinct fields one audit can see: every field of every followed response.
pub const MAX_OBSERVED: usize = crate::MAX_FIELDS * (crate::MAX_REDIRECTS + 1) + 1;
/// The catalog name of the page's generator meta element.
const GENERATOR: &str = "<meta name=\"generator\">";

#[derive(Deserialize)]
struct Entry {
    name: String,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Kind {
    /// The value names software, so a report can show it.
    Software,
    /// The name alone shows a component. The value can hold internal host
    /// names, addresses, paths or request identifiers and is never kept.
    Component,
}

/// The inspected headers, in the order a report lists them.
fn catalog() -> &'static [Entry] {
    static CATALOG: OnceLock<Vec<Entry>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../../resources/disclosure-headers.json"
        ))
        .expect("bundled disclosure headers must be valid")
    })
}

fn position(name: &str) -> Option<usize> {
    catalog()
        .iter()
        .position(|entry| entry.name.eq_ignore_ascii_case(name))
}

/// The headers of one audit that name software or components.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisclosureInventory {
    /// Distinct fields seen in all responses, including those not listed.
    pub observed: u16,
    /// The first fields in the order seen, within the report budget.
    pub records: Vec<DisclosureRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisclosureRecord {
    /// The field name, spelled as in the list of inspected headers.
    pub header: String,
    /// Set only for headers that name software, when the value is at most
    /// 256 bytes of printable ASCII.
    pub value: Option<String>,
    pub reveals: Reveals,
    /// False when only a redirect of the audit sent the field.
    pub final_response: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reveals {
    Version,
    Software,
    Component,
}

impl Reveals {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Version => "disclosure.version",
            Self::Software => "disclosure.software",
            Self::Component => "disclosure.component",
        }
    }
}

/// A distinct field seen so far: its catalog entry and, for software
/// headers, its whole value. Repeats in later responses only update it.
struct Seen {
    index: usize,
    value: Option<Vec<u8>>,
    record: Option<usize>,
}

/// Collects the inspected headers of every response of one audit, in order.
#[derive(Default)]
pub(crate) struct Collector {
    inventory: DisclosureInventory,
    seen: Vec<Seen>,
    text_bytes: usize,
    version: bool,
}

impl Collector {
    pub(crate) fn observe(&mut self, headers: &HeaderMap, final_response: bool) {
        let mut fields: Vec<(usize, &[u8])> = headers
            .iter()
            .filter_map(|(name, value)| Some((position(name.as_str())?, value.as_bytes())))
            .collect();
        // Map iteration order is unspecified. Repeats of one name keep theirs.
        fields.sort_by_key(|(index, _)| *index);
        for (index, raw) in fields {
            self.record(index, raw, final_response);
        }
    }

    /// One field, or the generator meta element, at `index` of the catalog.
    fn record(&mut self, index: usize, raw: &[u8], final_response: bool) {
        let entry = &catalog()[index];
        let value = trim(raw);
        let key = match entry.kind {
            Kind::Software if value.is_empty() => return,
            Kind::Software => Some(value.to_vec()),
            Kind::Component => None,
        };
        if let Some(seen) = self
            .seen
            .iter()
            .find(|seen| seen.index == index && seen.value == key)
        {
            if let (true, Some(record)) = (final_response, seen.record) {
                self.inventory.records[record].final_response = true;
            }
            return;
        }
        let (reveals, shown) = match entry.kind {
            Kind::Component => (Reveals::Component, None),
            Kind::Software if names_version(value) => (Reveals::Version, shown_value(value)),
            Kind::Software => (Reveals::Software, shown_value(value)),
        };
        self.version |= reveals == Reveals::Version;
        let inventory = &mut self.inventory;
        let bytes = shown.as_ref().map_or(0, String::len);
        // Keep a prefix of the distinct fields, so a gap never hides an
        // earlier field while a later one is listed.
        let record = (usize::from(inventory.observed) == inventory.records.len()
            && inventory.records.len() < MAX_RECORDS
            && self.text_bytes + bytes <= MAX_TEXT_BYTES)
            .then(|| {
                self.text_bytes += bytes;
                inventory.records.push(DisclosureRecord {
                    header: entry.name.clone(),
                    value: shown,
                    reveals,
                    final_response,
                });
                inventory.records.len() - 1
            });
        inventory.observed = inventory.observed.saturating_add(1);
        self.seen.push(Seen {
            index,
            value: key,
            record,
        });
    }

    /// The content of the page's `<meta name="generator">`, after the headers of
    /// the final response.
    pub(crate) fn observe_generator(&mut self, content: &str) {
        let index = catalog()
            .iter()
            .position(|entry| entry.name == GENERATOR)
            .expect("the catalog lists the generator meta element");
        // Content with characters a report cannot show still counts, unshown.
        self.record(index, content.as_bytes(), true);
    }

    /// The disclosure check, with the inventory stored in the settings.
    pub(crate) fn finish(self, settings: &mut ObservedSettings) -> Finding {
        let (status, detail) = if self.inventory.observed == 0 {
            (Status::Pass, "detail.disclosureNone")
        } else if self.version {
            (Status::Review, "detail.disclosureVersion")
        } else {
            (Status::Info, "detail.disclosureSoftware")
        };
        settings.disclosure = (self.inventory.observed > 0).then_some(self.inventory);
        finding("disclosure", status, detail)
    }
}

fn trim(bytes: &[u8]) -> &[u8] {
    let blank = |b: &u8| matches!(b, b' ' | b'\t');
    let start = bytes.iter().position(|b| !blank(b)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !blank(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn shown_value(value: &[u8]) -> Option<String> {
    (value.len() <= MAX_VALUE_BYTES && value.iter().all(|b| (0x20..=0x7E).contains(b)))
        .then(|| value.iter().map(|b| char::from(*b)).collect())
}

/// Whether a value names a version, following the product syntax of RFC 9110
/// section 10.1.5. A word that starts with a digit counts, as in "Drupal 10"
/// or "Jetty(9.4.43)", and so does a product version after "/" that starts
/// with one, as in "nginx/1.24.0". Inside a comment, "dcb/7F84" is a node
/// name rather than a product, so only whole words count there.
fn names_version(value: &[u8]) -> bool {
    let starts_version = |word: &[u8]| match word {
        [b'v' | b'V', digit, ..] | [digit, ..] => digit.is_ascii_digit(),
        [] => false,
    };
    let mut depth = 0_usize;
    let mut word_start = 0;
    for (at, byte) in value
        .iter()
        .enumerate()
        .chain(std::iter::once((value.len(), &b' ')))
    {
        if !matches!(byte, b' ' | b'\t' | b'(' | b')' | b',' | b';') {
            continue;
        }
        let word = &value[word_start..at];
        if starts_version(word) {
            return true;
        }
        if depth == 0
            && let Some(slash) = word.iter().position(|b| *b == b'/')
            && starts_version(&word[slash + 1..])
        {
            return true;
        }
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        word_start = at + 1;
    }
    false
}

impl DisclosureRecord {
    fn valid(&self) -> bool {
        let Some(index) = catalog().iter().position(|entry| entry.name == self.header) else {
            return false;
        };
        match catalog()[index].kind {
            Kind::Component => self.reveals == Reveals::Component && self.value.is_none(),
            Kind::Software => {
                self.reveals != Reveals::Component
                    && self.value.as_deref().is_none_or(|value| {
                        !value.is_empty()
                            && shown_value(value.as_bytes()).is_some()
                            && trim(value.as_bytes()).len() == value.len()
                    })
            }
        }
    }

    /// The value, or why the report has none.
    pub fn value_text(&self, language: Language) -> &str {
        match (&self.value, self.reveals) {
            (Some(value), _) => value,
            (None, Reveals::Component) => language.text("disclosure.valueNotKept"),
            (None, _) => language.text("disclosure.valueWithheld"),
        }
    }

    /// What the field reveals, and whether only a redirect sent it.
    pub fn meaning(&self, language: Language) -> String {
        let t = |key| language.text(key);
        let mut text = t(self.reveals.key()).to_owned();
        if !self.final_response {
            text.push('\n');
            text.push_str(t("disclosure.redirectOnly"));
        }
        text
    }
}

impl DisclosureInventory {
    pub(crate) fn valid(&self) -> bool {
        let records = &self.records;
        let distinct = records.iter().enumerate().all(|(i, record)| {
            (record.value.is_none() && record.reveals != Reveals::Component)
                || !records[..i]
                    .iter()
                    .any(|earlier| earlier.header == record.header && earlier.value == record.value)
        });
        self.observed > 0
            && usize::from(self.observed) <= MAX_OBSERVED
            && !records.is_empty()
            && records.len() <= MAX_RECORDS
            && records.len() <= usize::from(self.observed)
            && records
                .iter()
                .map(|record| record.value.as_ref().map_or(0, String::len))
                .sum::<usize>()
                <= MAX_TEXT_BYTES
            && records.iter().all(DisclosureRecord::valid)
            && distinct
    }

    /// The totals: distinct fields seen, and those over the report budget.
    pub fn summary_rows(&self, language: Language) -> Vec<(String, String)> {
        let t = |key| language.text(key);
        let mut rows = vec![(t("disclosure.fields").to_owned(), self.observed.to_string())];
        let omitted = usize::from(self.observed) - self.records.len();
        if omitted > 0 {
            rows.push((t("disclosure.omitted").to_owned(), omitted.to_string()));
        }
        rows
    }

    /// The totals, then each header with its value and meaning as lines.
    pub fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let mut rows = self.summary_rows(language);
        rows.extend(self.records.iter().map(|record| {
            (
                record.header.clone(),
                format!(
                    "{}\n{}",
                    record.value_text(language),
                    record.meaning(language)
                ),
            )
        }));
        rows
    }
}
