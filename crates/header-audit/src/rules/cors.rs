//! Observed CORS declarations, without Origin probes or a browser access test.

use super::finding;
use crate::{Finding, Status};
use reqwest::{Url, header::HeaderMap};

const MAX_ORIGIN_BYTES: usize = 4096;

// Preserve missing versus empty and reject repeated fields instead of picking one.
fn field<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let value = first.to_str().map_err(|_| ())?;
    Ok(Some(value.trim_matches([' ', '\t'])))
}

fn supported_origin(value: &str) -> bool {
    if value.len() > MAX_ORIGIN_BYTES
        || !value.is_ascii()
        || value.contains('*')
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == value
}

pub(super) fn evaluate(headers: &HeaderMap) -> Finding {
    let (Ok(origin), Ok(credentials)) = (
        field(headers, "access-control-allow-origin"),
        field(headers, "access-control-allow-credentials"),
    ) else {
        return finding("cors", Status::Review, "detail.corsUncertain");
    };
    let Some(origin) = origin else {
        return if credentials.is_some() {
            finding(
                "cors",
                Status::Review,
                "detail.corsCredentialsWithoutOrigin",
            )
        } else {
            finding("cors", Status::Info, "detail.corsMissing")
        };
    };
    if !matches!(origin, "*" | "null") && !supported_origin(origin) {
        return finding("cors", Status::Review, "detail.corsOriginUnassessed");
    }
    // Fetch requires the exact lowercase token. Presence alone is not permission.
    if credentials.is_some_and(|value| value != "true") {
        return finding("cors", Status::Review, "detail.corsCredentialsInvalid");
    }
    let detail = match (origin, credentials.is_some()) {
        ("*", true) => "detail.corsWildcardCredentials",
        ("*", false) => "detail.corsWildcard",
        ("null", true) => "detail.corsNullCredentials",
        ("null", false) => "detail.corsNull",
        (_, true) => "detail.corsExplicitCredentials",
        (_, false) => "detail.corsExplicit",
    };
    finding("cors", Status::Review, detail)
}
