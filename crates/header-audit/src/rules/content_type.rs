use super::{Finding, Status, finding};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

const MAX_MEDIA_TYPE_BYTES: usize = 255;

/// The declared type and subtype of a response. Header parameters are omitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeclaredContentType {
    Missing,
    Repeated,
    Unsupported,
    Limited,
    MediaType(String),
}

impl DeclaredContentType {
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::MediaType(name) => {
                name.len() <= MAX_MEDIA_TYPE_BYTES
                    && !name.bytes().any(|b| b.is_ascii_uppercase())
                    && media_type(name) == Some(name.as_str())
            }
            _ => true,
        }
    }

    pub(crate) fn display(&self, language: crate::text::Language) -> String {
        let key = match self {
            Self::Missing => "observed.absent",
            Self::Repeated => "observed.repeated",
            Self::Unsupported => "contentType.unsupported",
            Self::Limited => "contentType.limited",
            Self::MediaType(name) => return name.clone(),
        };
        language.text(key).to_owned()
    }
}

/// Whether this response supplies a document within the HTML check scope.
#[derive(Clone, Copy)]
pub(super) enum DocumentType {
    Html,
    Other,
    Unknown,
    NoDocument,
}

impl DocumentType {
    pub(super) fn inspect(status: u16, headers: &HeaderMap) -> (Self, DeclaredContentType) {
        use DeclaredContentType as Declared;
        let mut values = headers.get_all("content-type").iter();
        let (document, declared) = match (values.next(), values.next()) {
            (None, _) => (Self::Unknown, Declared::Missing),
            (Some(_), Some(_)) => (Self::Unknown, Declared::Repeated),
            (Some(field), None) => match field.to_str().ok().and_then(media_type) {
                Some(essence) => {
                    let declared = if essence.len() <= MAX_MEDIA_TYPE_BYTES {
                        Declared::MediaType(essence.to_ascii_lowercase())
                    } else {
                        Declared::Limited
                    };
                    (Self::classify(essence), declared)
                }
                None => (Self::Unknown, Declared::Unsupported),
            },
        };
        let document = if matches!(status, 204 | 205) {
            Self::NoDocument
        } else {
            document
        };
        (document, declared)
    }

    fn classify(essence: &str) -> Self {
        if essence.contains('*')
            || essence.eq_ignore_ascii_case("unknown/unknown")
            || essence.eq_ignore_ascii_case("application/unknown")
        {
            Self::Unknown
        } else if essence.eq_ignore_ascii_case("text/html")
            || essence.eq_ignore_ascii_case("application/xhtml+xml")
        {
            Self::Html
        } else {
            Self::Other
        }
    }

    pub(super) fn check(self, id: &'static str, evaluate: impl FnOnce() -> Finding) -> Finding {
        match self {
            Self::Html => evaluate(),
            Self::Other => finding(id, Status::NotApplicable, "detail.documentOnly"),
            Self::NoDocument => finding(id, Status::NotApplicable, "detail.noDocument"),
            Self::Unknown => finding(id, Status::Review, "detail.contentTypeUncertain"),
        }
    }
}

// Accept a bounded ASCII subset of RFC 9110 media-type syntax. Browser recovery
// is deliberately not emulated. Validate parameters too, so a combined field
// cannot hide another type behind a semicolon. No parameter values are retained.
fn media_type(value: &str) -> Option<&str> {
    let value = value.trim_matches([' ', '\t']);
    let (kind, rest) = token(value);
    let (subtype, mut rest) = token(rest.strip_prefix('/')?);
    if kind.is_empty() || subtype.is_empty() {
        return None;
    }
    let essence = &value[..value.len() - rest.len()];
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return Some(essence);
        }
        rest = rest.strip_prefix(';')?.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }
        let (name, tail) = token(rest);
        if name.is_empty() {
            return None;
        }
        rest = tail.strip_prefix('=')?;
        if rest.starts_with('"') {
            rest = after_quoted_value(rest)?;
        } else {
            let (parameter, tail) = token(rest);
            if parameter.is_empty() {
                return None;
            }
            rest = tail;
        }
    }
}

pub(super) fn token(value: &str) -> (&str, &str) {
    let length_bytes = value
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
        .count();
    value.split_at(length_bytes)
}

fn after_quoted_value(value: &str) -> Option<&str> {
    let mut bytes = value.bytes().enumerate().skip(1);
    while let Some((index_bytes, byte)) = bytes.next() {
        match byte {
            b'"' => return Some(&value[index_bytes + 1..]),
            b'\\' => match bytes.next()? {
                (_, b'\t' | b' '..=b'~') => {}
                _ => return None,
            },
            b'\t' | b' '..=b'~' => {}
            _ => return None,
        }
    }
    None
}
