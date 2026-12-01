//! Found pages saved as an address list file: the suggested pages active, every other
//! page commented out and grouped by section. `--url-list` reads the file as it is.
//! Addresses and section names are canonical URLs without line breaks, so nothing a
//! sitemap lists can add an active line.

use super::{FoundPages, PagesError};
use crate::{
    files::{self, Existing, PublishError},
    scan::MAX_ADDRESS_LIST_BYTES,
    text::english as t,
};
use std::{
    collections::{HashMap, HashSet},
    io::Write,
    path::Path,
};

pub fn render_url_list(found: &FoundPages) -> Result<String, PagesError> {
    let mut out = String::new();
    let mut comment = |text: &str| {
        out.push_str("# ");
        out.push_str(text);
        out.push('\n');
    };
    comment(&t("pages.listTitle").replace("{source}", &found.source_text()));
    comment(&found.summary());
    for note in found.note_lines() {
        comment(&note);
    }
    comment(t("pages.listHelp"));
    let mut groups: Vec<(&str, Vec<usize>)> = Vec::new();
    let mut positions: HashMap<&str, usize> = HashMap::new();
    for (index, page) in found.pages.iter().enumerate() {
        let at = *positions.entry(page.section.as_str()).or_insert_with(|| {
            groups.push((page.section.as_str(), Vec::new()));
            groups.len() - 1
        });
        groups[at].1.push(index);
    }
    let suggested: HashSet<usize> = found.suggested.iter().copied().collect();
    for (section, pages) in groups {
        let heading = if pages.len() == 1 {
            t("pages.listSectionOne").replace("{section}", section)
        } else {
            t("pages.listSection")
                .replace("{section}", section)
                .replace("{count}", &pages.len().to_string())
        };
        out.push('\n');
        out.push_str("# ");
        out.push_str(&heading);
        out.push('\n');
        for index in pages {
            if !suggested.contains(&index) {
                out.push_str("# ");
            }
            out.push_str(&found.pages[index].address);
            out.push('\n');
        }
    }
    // The page limits keep a list well under this, so this is only a guard.
    if out.len() > MAX_ADDRESS_LIST_BYTES {
        return Err("pages.listSize".into());
    }
    Ok(out)
}

/// Writes a new file and never replaces one.
pub fn save_url_list(found: &FoundPages, path: &Path) -> Result<(), PagesError> {
    let text = render_url_list(found)?;
    files::publish(path, Existing::Keep, |file| file.write_all(text.as_bytes())).map_err(|error| {
        PagesError::from(match error {
            PublishError::InvalidPath => "pages.listPath",
            PublishError::Exists => "pages.listExists",
            PublishError::Write => "pages.listWrite",
        })
    })
}
