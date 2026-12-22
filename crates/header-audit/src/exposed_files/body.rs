//! Reading the start of a body: its text, its JSON, what a gzip file holds and the
//! marks in it. Nothing here knows which file was asked for.

use super::MAX_READ_BYTES;
use reqwest::header::HeaderMap;
use std::io::Read;
use zeroize::Zeroize;

/// Reads the members at the top level of the JSON object at the start of an
/// answer, in order, as far as the answer goes. `member` hears the name of each,
/// with its value when the name is in `values`. The value of any other member is
/// skipped unread, so a member counts even when the read cuts its value. An
/// answer that is no JSON object gives no member.
pub(super) fn json_members(
    bytes: &[u8],
    values: &[&str],
    member: &mut dyn FnMut(&str, Option<&serde_json::Value>),
) {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    // A cut answer ends in an error, after the members read before the cut.
    let _ = serde::Deserializer::deserialize_map(
        &mut serde_json::Deserializer::from_slice(bytes),
        Members { values, member },
    );
}

/// The visitor of [`json_members`].
struct Members<'a> {
    values: &'a [&'a str],
    member: &'a mut dyn FnMut(&str, Option<&serde_json::Value>),
}

impl<'de> serde::de::Visitor<'de> for Members<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(name) = map.next_key::<String>()? {
            if self.values.contains(&name.as_str()) {
                let value: serde_json::Value = map.next_value()?;
                (self.member)(&name, Some(&value));
            } else {
                (self.member)(&name, None);
                map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

/// A Content-Type of text/html, which no file on the list is served as except the
/// pages, whose signatures are HTML anyway.
pub(super) fn html(headers: &HeaderMap) -> bool {
    headers.get_all("content-type").iter().any(|value| {
        value
            .as_bytes()
            .split(|b| *b == b';')
            .next()
            .is_some_and(|media| media.trim_ascii().eq_ignore_ascii_case(b"text/html"))
    })
}

/// The first bytes of a gzip file with deflate in it (RFC 1952 2.3.1).
const GZIP: &[u8] = &[0x1f, 0x8b, 0x08];

/// Whether `bytes` are gzip and what they hold passes `check`. Only the start is
/// decoded, at most [`MAX_READ_BYTES`], and a body cut by the read limit keeps
/// what came before the cut. A page sent with Content-Encoding gzip is gzip too,
/// so the check is on what is inside, never on the gzip header alone.
pub(super) fn gunzipped(bytes: &[u8], check: impl FnOnce(&[u8]) -> bool) -> bool {
    if !bytes.starts_with(GZIP) {
        return false;
    }
    let mut inner = Vec::with_capacity(MAX_READ_BYTES);
    // An error ends the stream where the body was cut. What was decoded stays.
    let _ = flate2::read::GzDecoder::new(bytes)
        .take(MAX_READ_BYTES as u64)
        .read_to_end(&mut inner);
    let found = check(&inner);
    inner.zeroize();
    found
}

pub(super) fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

/// A JSON key: the quoted name, then a colon after any white space. "auth" is not
/// found in "auths".
pub(super) fn json_key(bytes: &[u8], name: &[u8]) -> bool {
    let quoted = [&b"\""[..], name, &b"\""[..]].concat();
    bytes
        .windows(quoted.len())
        .enumerate()
        .filter(|(_, window)| *window == quoted.as_slice())
        .any(|(at, _)| {
            bytes[at + quoted.len()..]
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                == Some(&b':')
        })
}

/// `start` followed by a digit: a name with its version, such as nginx/1.27.0.
pub(super) fn version_after(bytes: &[u8], start: &[u8]) -> bool {
    bytes
        .windows(start.len() + 1)
        .any(|window| window.starts_with(start) && window[start.len()].is_ascii_digit())
}

/// The UTF-8 text of `bytes` without a BOM, and without the last line when the
/// body went on past them. None for bytes that are not UTF-8.
pub(super) fn text(bytes: &[u8], complete: bool) -> Option<&str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        // A character cut by the read limit, not text that is not UTF-8.
        Err(error) if !complete && error.error_len().is_none() => {
            std::str::from_utf8(&bytes[..error.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Some(if complete {
        text
    } else {
        text.rfind('\n').map_or("", |end| &text[..end])
    })
}

/// Lines that are not blank and not a # comment, with their ends trimmed.
pub(super) fn content_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// Whether a line, after its indent, starts with `start`.
pub(super) fn line_starts(text: &str, start: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().starts_with(start))
}

/// Whether `text` starts with `shape`, where 0 stands for a digit, A for an
/// uppercase letter, a for a lowercase letter and any other byte for itself.
pub(super) fn shaped(text: &str, shape: &str) -> bool {
    text.len() >= shape.len()
        && text.bytes().zip(shape.bytes()).all(|(c, s)| match s {
            b'0' => c.is_ascii_digit(),
            b'A' => c.is_ascii_uppercase(),
            b'a' => c.is_ascii_lowercase(),
            _ => c == s,
        })
}
