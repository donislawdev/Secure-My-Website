//! Pages listed in a local file: a sitemap (plain or gzip), a CSV file or a text list.
//! Reading a file sends nothing, so a sitemap index in a file is not followed.
//!
//! A CSV file or a text list is read entry by entry. Spreadsheets often save CSV in
//! the code page of the system, so an entry that is not UTF-8 is counted and skipped
//! while the other entries, usually plain ASCII addresses, are still read.

use super::{
    Collector, Column, FileFormat, FoundPages, MAX_PAGES_FILE_BYTES, MAX_SITEMAP_BYTES, PageSource,
    PagesError, absolute,
    sitemap::{self, Kind},
    typed,
};
use crate::{
    files::{self, ReadError},
    text::is_hidden,
};
use reqwest::Url;
use std::path::Path;

/// Header names of a CSV column of addresses, compared without regard to case.
const ADDRESS_HEADERS: [&str; 9] = [
    "url",
    "urls",
    "address",
    "addresses",
    "loc",
    "location",
    "page",
    "page url",
    "link",
];
/// A longer header is not shown, it is more likely data than a name.
const MAX_COLUMN_NAME_CHARS: usize = 64;

pub fn read_pages_file(path: &Path) -> Result<FoundPages, PagesError> {
    let mut bytes = Vec::new();
    files::read_limited(path, MAX_PAGES_FILE_BYTES, &mut bytes).map_err(|error| match error {
        ReadError::Read => "pages.fileRead",
        ReadError::TooLarge => "pages.fileSize",
    })?;
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    parse_pages_file(&bytes, extension.as_deref())
}

/// `extension` is the file name extension in lower case. It decides only between CSV
/// and a text list. A sitemap is recognised by its content.
pub fn parse_pages_file(bytes: &[u8], extension: Option<&str>) -> Result<FoundPages, PagesError> {
    if bytes.len() > MAX_PAGES_FILE_BYTES {
        return Err("pages.fileSize".into());
    }
    // Excel saves "Unicode text" as UTF-16, where every address would look broken.
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        return Err("pages.fileUtf16".into());
    }
    let content = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let starts_xml = content
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'<');
    if bytes.starts_with(&[0x1f, 0x8b]) || starts_xml {
        return read_sitemap(bytes);
    }
    match extension {
        Some("csv") => read_table(content, None),
        Some("tsv") => read_table(content, Some(b'\t')),
        _ => Ok(read_text(content)),
    }
}

fn read_sitemap(bytes: &[u8]) -> Result<FoundPages, PagesError> {
    let mut collector = Collector::new(None);
    let mut sitemaps = 0;
    let kind = sitemap::read(bytes, MAX_SITEMAP_BYTES, &mut |kind, loc| match kind {
        Kind::Pages => collector.offer(loc.and_then(absolute)),
        Kind::Index => sitemaps += 1,
    })
    .map_err(|error| PagesError::from(error.key()))?;
    if kind == Kind::Index {
        return Err(PagesError {
            key: "pages.fileIndex",
            count: Some(sitemaps),
        });
    }
    Ok(collector.finish(PageSource::File {
        format: FileFormat::Sitemap,
        column: None,
    }))
}

/// One address per line, as in an address list for a scan: blank lines and lines
/// starting with `#` are skipped, and a missing scheme means HTTPS.
fn read_text(content: &[u8]) -> FoundPages {
    let mut collector = Collector::new(None);
    for line in content.split(|byte| *byte == b'\n') {
        match std::str::from_utf8(line).map(str::trim) {
            Ok(line) if line.is_empty() || line.starts_with('#') => {}
            Ok(line) => collector.offer(typed(line)),
            Err(_) if line.trim_ascii().starts_with(b"#") => {}
            Err(_) => collector.not_text(),
        }
    }
    collector.finish(PageSource::File {
        format: FileFormat::Text,
        column: None,
    })
}

fn read_table(content: &[u8], delimiter: Option<u8>) -> Result<FoundPages, PagesError> {
    let delimiter = delimiter.unwrap_or_else(|| guess_delimiter(content));
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .flexible(true)
        .from_reader(content);
    let mut rows = reader
        .byte_records()
        .map(|row| row.map_err(|_| PagesError::from("pages.csv")))
        // A row of empty cells is a blank line, not an entry.
        .filter(
            |row| !matches!(row, Ok(row) if row.iter().all(|cell| cell.trim_ascii().is_empty())),
        );
    let mut collector = Collector::new(None);
    let Some(first) = rows.next().transpose()? else {
        return Ok(collector.finish(table_source(None)));
    };
    let first_address = first.iter().position(|cell| address(cell).is_some());
    let column = if let Some(number) = first_address {
        // The first row already lists an address, so the file has no header.
        collector.offer(address(&first[number]));
        Column {
            number: number + 1,
            name: None,
        }
    } else if let Some(number) = first.iter().position(|cell| {
        ADDRESS_HEADERS.contains(
            &String::from_utf8_lossy(cell)
                .trim()
                .to_ascii_lowercase()
                .as_str(),
        )
    }) {
        Column {
            number: number + 1,
            name: column_name(&first[number]),
        }
    } else {
        // No known header: the first column with an address in the first data row.
        let Some(row) = rows.next().transpose()? else {
            return Err("pages.noColumn".into());
        };
        let Some(number) = row.iter().position(|cell| address(cell).is_some()) else {
            return Err("pages.noColumn".into());
        };
        collector.offer(address(&row[number]));
        Column {
            number: number + 1,
            name: first.get(number).and_then(column_name),
        }
    };
    for row in rows {
        match row?.get(column.number - 1).map(std::str::from_utf8) {
            Some(Err(_)) => collector.not_text(),
            cell => collector.offer(cell.and_then(Result::ok).and_then(absolute)),
        }
    }
    Ok(collector.finish(table_source(Some(column))))
}

/// The address in one cell, when the cell is UTF-8 text.
fn address(cell: &[u8]) -> Option<Url> {
    std::str::from_utf8(cell).ok().and_then(absolute)
}

fn table_source(column: Option<Column>) -> PageSource {
    PageSource::File {
        format: FileFormat::Csv,
        column,
    }
}

/// The header of the column, shown on one line, so only short plain text.
fn column_name(cell: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(cell).ok()?.trim();
    (!name.is_empty()
        && name.chars().count() <= MAX_COLUMN_NAME_CHARS
        && !name.chars().any(is_hidden))
    .then(|| name.to_owned())
}

/// The most frequent of comma, semicolon and tab in the first line. Spreadsheets in
/// many languages save CSV with semicolons.
fn guess_delimiter(content: &[u8]) -> u8 {
    let line = content
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    b",;\t"
        .iter()
        .map(|&delimiter| {
            (
                line.iter().filter(|byte| **byte == delimiter).count(),
                delimiter,
            )
        })
        // On a tie the earlier one wins: max_by_key keeps the last maximum, so reverse.
        .rev()
        .max_by_key(|(count, _)| *count)
        .map_or(b',', |(_, delimiter)| delimiter)
}
