//! Observed CORS declarations, without Origin probes or a browser access test.

pub(crate) mod exposure;
#[cfg(test)]
mod exposure_tests;
pub(crate) mod max_age;
#[cfg(test)]
mod max_age_tests;
pub(crate) mod request_lists;
#[cfg(test)]
mod request_lists_tests;
#[cfg(test)]
mod request_notes_tests;
pub(crate) mod token_list;

use super::finding;
use crate::evidence::SettingFact;
use crate::{Finding, Status};
use reqwest::{Url, header::HeaderMap};

const MAX_ORIGIN_BYTES: usize = 4096;

enum TokenError {
    Invalid,
    Limited,
}

// Consumers must discard partial observations on failure, including a bad suffix.
fn tokens<'a>(
    headers: &'a HeaderMap,
    name: &str,
    mut visit: impl FnMut(&'a str),
) -> Result<bool, TokenError> {
    let mut segments = 0;
    let mut any = false;
    for value in headers.get_all(name) {
        for item in value.to_str().map_err(|_| TokenError::Invalid)?.split(',') {
            segments += 1;
            if segments > 64 {
                return Err(TokenError::Limited);
            }
            let token = item.trim_matches([' ', '\t']);
            if token.is_empty() {
                continue;
            }
            if !super::content_type::token(token).1.is_empty() {
                return Err(TokenError::Invalid);
            }
            any = true;
            visit(token);
        }
    }
    Ok(any)
}

pub(super) fn collect_facts(headers: &HeaderMap, out: &mut Vec<SettingFact>) {
    if ![
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "access-control-max-age",
        "vary",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
    {
        return;
    }
    let mut origin = false;
    let mut wildcard = false;
    let vary = tokens(headers, "vary", |token| {
        origin |= token.eq_ignore_ascii_case("Origin");
        wildcard |= token == "*";
    });
    let value = match vary {
        Err(_) => "value.unassessed",
        Ok(_) if !headers.contains_key("vary") => "value.undeclared",
        Ok(_) if wildcard => "value.varyAll",
        Ok(_) if origin => "value.varyOrigin",
        Ok(_) => "value.originNotListed",
    };
    out.push(SettingFact::new("fact.cors.vary", value));
}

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

pub(crate) fn supported_origin(value: &str) -> bool {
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

pub(super) fn evaluate(headers: &HeaderMap, settings: &mut crate::ObservedSettings) -> Finding {
    settings.cors_max_age = Some(max_age::CorsMaxAge::inspect(headers));
    settings.cors_exposure = Some(exposure::CorsExposure::inspect(
        headers,
        "access-control-expose-headers",
        false,
    ));
    settings.cors_requests = Some(request_lists::CorsRequestLists::inspect(headers));
    let (Ok(origin), Ok(credentials)) = (
        field(headers, "access-control-allow-origin"),
        field(headers, "access-control-allow-credentials"),
    ) else {
        return finding("cors", Status::Review, "detail.corsUncertain");
    };
    let Some(origin) = origin else {
        // Without Allow-Origin the response shares nothing, credentials or not.
        return finding(
            "cors",
            Status::Info,
            if credentials.is_some() {
                "detail.corsCredentialsWithoutOrigin"
            } else {
                "detail.corsMissing"
            },
        );
    };
    if !matches!(origin, "*" | "null") {
        if !supported_origin(origin) {
            return finding("cors", Status::Review, "detail.corsOriginUnassessed");
        }
        settings.cors_origin = Some(origin.to_owned());
    }
    // Fetch requires the exact lowercase token. Presence alone is not permission.
    if credentials.is_some_and(|value| value != "true") {
        return finding("cors", Status::Review, "detail.corsCredentialsInvalid");
    }
    // A page of any site can get the origin null in a sandboxed frame, so null with
    // credentials lets any site read what a signed-in visitor sees. One named origin
    // without credentials is a deliberate, narrow permission.
    let (status, detail) = match (origin, credentials.is_some()) {
        ("*", true) => (Status::Review, "detail.corsWildcardCredentials"),
        ("*", false) => (Status::Review, "detail.corsWildcard"),
        ("null", true) => (Status::Warning, "detail.corsNullCredentials"),
        ("null", false) => (Status::Review, "detail.corsNull"),
        (_, true) => (Status::Review, "detail.corsExplicitCredentials"),
        (_, false) => (Status::Info, "detail.corsExplicit"),
    };
    finding("cors", status, detail)
}
