//! Central resources shared by reports, the CLI and the desktop frontend.
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeMap, sync::OnceLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    En,
    Pl,
}

/// The texts of one language by their keys. They point into the bundled file, because
/// every start of the CLI reads all of them to show a few.
type Dictionary = BTreeMap<&'static str, Text>;

/// A text, copied only when the file writes some of its characters as escapes.
#[derive(Deserialize)]
struct Text(#[serde(borrow)] Cow<'static, str>);

impl Language {
    fn dictionary(self) -> &'static Dictionary {
        static EN: OnceLock<Dictionary> = OnceLock::new();
        static PL: OnceLock<Dictionary> = OnceLock::new();
        let (cache, source) = match self {
            Self::En => (&EN, include_str!("../../../resources/en.json")),
            Self::Pl => (&PL, include_str!("../../../resources/pl.json")),
        };
        cache.get_or_init(|| {
            serde_json::from_str(source).expect("bundled translation resources must be valid")
        })
    }

    pub fn text(self, key: &str) -> &str {
        self.dictionary()
            .get(key)
            .map_or(key, |text| text.0.as_ref())
    }

    /// A text with its `{name}` placeholders filled in.
    pub(crate) fn filled<'a>(
        self,
        key: &str,
        values: impl IntoIterator<Item = (&'a str, String)>,
    ) -> String {
        fill(self.text(key), &values.into_iter().collect())
    }
}

/// Resolves only bundled keys. Untrusted input is never interned or retained.
pub(crate) fn resource_key(key: &str, prefix: &str) -> Option<&'static str> {
    key.starts_with(prefix)
        .then(|| Language::En.dictionary().get_key_value(key))
        .flatten()
        .map(|(key, _)| *key)
}

pub fn english(key: &str) -> &str {
    Language::En.text(key)
}

/// Fills the `{name}` placeholders of a template in one pass, so text inside a value,
/// such as a column header from a file, is never read as another placeholder. An
/// unknown placeholder stays as it is.
pub(crate) fn fill(template: &str, values: &BTreeMap<&str, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let value = after
            .find('}')
            .and_then(|end| values.get(&after[..end]).map(|value| (value, end)));
        if let Some((value, end)) = value {
            out.push_str(value);
            rest = &after[end + 1..];
        } else {
            out.push('{');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// True for a character a terminal or window does not show as itself: a control
/// character, or one that reorders the text around it. Text a person writes or a file
/// names, shown on one line, must not hold one, or the screen could show something
/// other than what the file says.
pub(crate) fn is_hidden(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}
