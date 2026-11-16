//! Observed CORS declarations, without Origin probes or a browser access test.

pub(crate) mod exposure;
#[cfg(test)]
mod exposure_tests;
pub(crate) mod request_notes;
#[cfg(test)]
mod request_notes_tests;

use super::finding;
use crate::evidence::SettingFact;
use crate::{Finding, Status};
use reqwest::{Url, header::HeaderMap};

const MAX_ORIGIN_BYTES: usize = 4096;

const METHODS: &[(&str, &str)] = &[
    ("GET", "value.methodGet"),
    ("HEAD", "value.methodHead"),
    ("POST", "value.methodPost"),
    ("PUT", "value.methodPut"),
    ("PATCH", "value.methodPatch"),
    ("DELETE", "value.methodDelete"),
    ("OPTIONS", "value.methodOptions"),
    ("*", "value.wildcard"),
];
const HEADERS: &[(&str, &str)] = &[
    ("Authorization", "value.authorization"),
    ("Content-Type", "value.contentType"),
    ("Accept", "value.accept"),
    ("*", "value.wildcard"),
];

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
    // Request-header names keep their existing closed projection. Exposed
    // response-header names are recorded separately by CorsExposure.
    for (field, label, known, case_sensitive) in [
        (
            "access-control-allow-methods",
            "fact.cors.methods",
            METHODS,
            true,
        ),
        (
            "access-control-allow-headers",
            "fact.cors.headers",
            HEADERS,
            false,
        ),
    ] {
        let mut matched = 0u16;
        let mut other = false;
        let valid = tokens(headers, field, |token| {
            if let Some(index) = known.iter().position(|(name, _)| {
                if case_sensitive {
                    token == *name
                } else {
                    token.eq_ignore_ascii_case(name)
                }
            }) {
                matched |= 1 << index;
            } else {
                other = true;
            }
        });
        match valid {
            Ok(true) => {
                for (index, (_, key)) in known.iter().enumerate() {
                    if matched & (1 << index) != 0 {
                        out.push(SettingFact::new(label, key));
                    }
                }
                if other {
                    out.push(SettingFact::new(label, "value.otherTokens"));
                }
            }
            Ok(false) if !headers.contains_key(field) => {
                out.push(SettingFact::new(label, "value.undeclared"))
            }
            Ok(false) => out.push(SettingFact::new(label, "value.emptyList")),
            Err(_) => out.push(SettingFact::new(label, "value.unassessed")),
        }
    }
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
    settings.cors_exposure = Some(exposure::CorsExposure::inspect(headers));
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
