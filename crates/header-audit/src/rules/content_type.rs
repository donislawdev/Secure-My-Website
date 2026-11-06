use super::{Finding, Status, finding};
use reqwest::header::HeaderMap;

/// Whether this response supplies a document within the HTML check scope.
#[derive(Clone, Copy)]
pub(super) enum DocumentType {
    Html,
    Other,
    Unknown,
    NoDocument,
}

impl DocumentType {
    pub(super) fn from_response(status: u16, headers: &HeaderMap) -> Self {
        if matches!(status, 204 | 205) {
            return Self::NoDocument;
        }
        let mut values = headers.get_all("content-type").iter();
        let Some(value) = values.next() else {
            return Self::Unknown;
        };
        if values.next().is_some() {
            return Self::Unknown;
        }
        let Some(essence) = value.to_str().ok().and_then(media_type) else {
            return Self::Unknown;
        };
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
