//! Observed CORS declarations, and in a scan of an https address the answers to
//! requests as other sites (`cors_probe`), the last one a preflight. No browser access test.

pub(crate) mod exposure;
#[cfg(test)]
mod exposure_tests;
pub(crate) mod max_age;
#[cfg(test)]
mod max_age_tests;
#[cfg(test)]
mod probe_tests;
pub(crate) mod request_lists;
#[cfg(test)]
mod request_lists_tests;
#[cfg(test)]
mod request_notes_tests;
pub(crate) mod token_list;

use super::{finding, rank};
use crate::cors_probe::{CorsProbe, CorsResult, CorsTest, preflight::PreflightResult};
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

/// What the requests as other sites show, when one of them was let in. The most
/// serious answer wins, and the first test at the same level. The preflight is the last.
pub(crate) fn probe_outcome(probe: &CorsProbe) -> Option<(Status, &'static str)> {
    let changes = probe
        .preflight
        .as_ref()
        .and_then(|asked| match asked.result {
            PreflightResult::Allowed { credentials, .. } => Some(if credentials {
                (Status::Warning, "detail.corsPreflightCredentials")
            } else {
                (Status::Review, "detail.corsPreflight")
            }),
            _ => None,
        });
    probe
        .answers
        .iter()
        .filter_map(|answer| {
            let credentials = match answer.result {
                CorsResult::Allowed { credentials, .. } => credentials,
                CorsResult::AnySite {} => return Some((Status::Review, "detail.corsWildcard")),
                _ => return None,
            };
            Some(match (answer.test, credentials) {
                (CorsTest::OtherSite, true) => (Status::Warning, "detail.corsProbeAnyCredentials"),
                (CorsTest::OtherSite, false) => (Status::Review, "detail.corsProbeAny"),
                (CorsTest::Null, true) => (Status::Warning, "detail.corsNullCredentials"),
                (CorsTest::Null, false) => (Status::Review, "detail.corsNull"),
                (CorsTest::Prefix, true) => (Status::Warning, "detail.corsProbePrefixCredentials"),
                (CorsTest::Prefix, false) => (Status::Review, "detail.corsProbePrefix"),
                // Needs someone who can change the visitor's unencrypted traffic.
                (CorsTest::Http, true) => (Status::Review, "detail.corsProbeHttpCredentials"),
                (CorsTest::Http, false) => (Status::Info, "detail.corsProbeHttp"),
            })
        })
        .chain(changes)
        .fold(None, |worst, next| match worst {
            Some(worst) if rank(worst.0) <= rank(next.0) => Some(worst),
            _ => Some(next),
        })
}

/// Puts the answer to the requests as other sites in place of the result without
/// Origin when it is at least as serious. A plain * keeps the result without
/// Origin at the same level, because that one also tells about the cookies.
pub(crate) fn apply_probe(findings: &mut [Finding], probe: &CorsProbe) {
    let Some((status, detail)) = probe_outcome(probe) else {
        return;
    };
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "cors") {
        let replace = rank(status) < rank(slot.status)
            || (rank(status) == rank(slot.status) && detail != "detail.corsWildcard");
        if replace {
            *slot = finding("cors", status, detail);
        }
    }
}
