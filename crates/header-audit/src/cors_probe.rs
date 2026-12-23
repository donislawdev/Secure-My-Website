//! Requests that name another site in the Origin header, to see which sites the
//! address lets read its responses in a browser.
//!
//! Up to four GETs of the address the audit ended on, without a token or cookies
//! and without following redirects, each with a different Origin. Only
//! Access-Control-Allow-Origin, Access-Control-Allow-Credentials and Vary are read,
//! never the body. A server that allows the first, unrelated site allows any site,
//! so the other requests are not sent, and neither are they after a 429. The question
//! whether that site may also send changes (`preflight`) comes last.

pub mod preflight;

use crate::{
    ACCEPT, AuditError, DEADLINE, client_for_many,
    rules::{cors::supported_origin, csp::script_nonces},
    text::Language,
    tls, transport_error, validate_headers,
};
use preflight::Preflight;
use reqwest::{Url, blocking::Client, header::HeaderMap};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// A site that cannot exist (RFC 6761 reserves .invalid), named so a server log
/// shows who asked.
pub const OTHER_SITE: &str = "https://secure-my-website.invalid";
/// Appended to the audited host name for the look-alike test.
pub const LOOK_ALIKE_SUFFIX: &str = ".secure-my-website.invalid";

/// The tests, in the order they are sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CorsTest {
    /// An unrelated site.
    OtherSite,
    /// The origin of a sandboxed frame or a local file.
    Null,
    /// A site whose name starts with the audited host name.
    Prefix,
    /// The audited host over http://.
    Http,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorsProbe {
    pub answers: Vec<CorsAnswer>,
    /// Whether an unrelated site may send changes. None when the site asked to slow
    /// down before, or no request could be sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preflight: Option<Preflight>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorsAnswer {
    pub test: CorsTest,
    /// The Origin header as sent.
    pub origin: String,
    /// The HTTP status, when a response came.
    pub status: Option<u16>,
    pub result: CorsResult,
}

/// What a browser would decide for a script of `origin`, by the CORS check of Fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
pub enum CorsResult {
    /// Access-Control-Allow-Origin named the origin sent. `credentials` when
    /// Access-Control-Allow-Credentials is exactly true, `vary_origin` when Vary
    /// lists Origin or *.
    Allowed {
        credentials: bool,
        vary_origin: bool,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// Access-Control-Allow-Origin: *, which never covers cookies.
    AnySite {},
    /// No Access-Control-Allow-Origin, another value, or more than one.
    NotAllowed {},
    /// A redirect, not followed.
    Redirect {},
    /// 429 without Access-Control-Allow-Origin: the site asked to slow down, so the
    /// answer tells nothing about CORS. No more requests follow it.
    RateLimited {},
    /// No usable response.
    Failed { key: String },
}

/// What the tests found, and what only this run may know.
pub(crate) struct Asked {
    pub(crate) probe: CorsProbe,
    /// The nonces of the CSP of every page that came back, once for each page. They are
    /// compared and forgotten, never saved.
    pub(crate) nonces: Vec<String>,
}

/// Sends the tests to `target`, the https address the audit ended on.
pub(crate) fn probe(target: &Url) -> Asked {
    match tls::config().and_then(|tls| client_for_many(tls).build().map_err(transport_error)) {
        Ok(client) => ask_all(&client, target),
        Err(error) => Asked {
            nonces: Vec::new(),
            probe: CorsProbe {
                answers: tests(target)
                    .into_iter()
                    .map(|(test, origin)| CorsAnswer {
                        test,
                        origin,
                        status: None,
                        result: CorsResult::Failed {
                            key: error.key().to_owned(),
                        },
                    })
                    .collect(),
                preflight: None,
            },
        },
    }
}

/// The status of a site that asks for fewer requests, so nothing more is sent.
const SLOW_DOWN: u16 = 429;

/// A status that sends a browser to another address.
const fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// [`probe`] with any client and address, so tests can use a local port.
fn ask_all(client: &Client, target: &Url) -> Asked {
    let started = Instant::now();
    let mut answers = Vec::new();
    let mut nonces = Vec::new();
    for (test, origin) in tests(target) {
        let (status, result) = match ask(client, target, &origin, started, &mut nonces) {
            Ok((status, result)) => (Some(status), result),
            Err(error) => (
                None,
                CorsResult::Failed {
                    key: error.key().to_owned(),
                },
            ),
        };
        let stop = (test == CorsTest::OtherSite && result.allows()) || status == Some(SLOW_DOWN);
        answers.push(CorsAnswer {
            test,
            origin,
            status,
            result,
        });
        if stop {
            break;
        }
    }
    let slow_down = answers
        .last()
        .is_some_and(|answer| answer.status == Some(SLOW_DOWN));
    let preflight = (!slow_down).then(|| preflight::ask(client, target, started));
    Asked {
        probe: CorsProbe { answers, preflight },
        nonces,
    }
}

/// The Origin values for `target`, in order. No look-alike name for an IPv6
/// address, and no http:// test when the address is already http://.
fn tests(target: &Url) -> Vec<(CorsTest, String)> {
    let mut tests = vec![
        (CorsTest::OtherSite, OTHER_SITE.to_owned()),
        (CorsTest::Null, "null".to_owned()),
    ];
    let Some(host) = target.host_str() else {
        return tests;
    };
    let prefix = format!("https://{host}{LOOK_ALIKE_SUFFIX}");
    if !host.starts_with('[') && supported_origin(&prefix) {
        tests.push((CorsTest::Prefix, prefix));
    }
    if target.scheme() == "https" {
        let port = target
            .port()
            .map(|port| format!(":{port}"))
            .unwrap_or_default();
        if let Ok(http) = Url::parse(&format!("http://{host}{port}")) {
            tests.push((CorsTest::Http, http.origin().ascii_serialization()));
        }
    }
    tests
}

fn ask(
    client: &Client,
    target: &Url,
    origin: &str,
    started: Instant,
    nonces: &mut Vec<String>,
) -> Result<(u16, CorsResult), AuditError> {
    let remaining = DEADLINE
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or(AuditError::Timeout)?;
    // The body is never read, the response is dropped with its connection.
    let response = client
        .get(target.clone())
        .timeout(remaining)
        .header("accept", ACCEPT)
        .header("origin", origin)
        .send()
        .map_err(transport_error)?;
    validate_headers(response.headers())?;
    let status = response.status().as_u16();
    if response.status().is_success() {
        nonces.extend(script_nonces(response.headers()));
    }
    if is_redirect(status) {
        return Ok((status, CorsResult::Redirect {}));
    }
    let result = read(response.headers(), origin);
    // A rate limit page rarely carries CORS headers, so a refusal there means nothing.
    if status == SLOW_DOWN && !result.allows() {
        return Ok((status, CorsResult::RateLimited {}));
    }
    Ok((status, result))
}

/// The CORS check of Fetch: one Access-Control-Allow-Origin equal to the origin
/// sent, or *. Credentials need exactly one Access-Control-Allow-Credentials: true.
fn read(headers: &HeaderMap, sent: &str) -> CorsResult {
    let trim = |value: &[u8]| -> Vec<u8> { value.trim_ascii().to_vec() };
    let mut origins = headers.get_all("access-control-allow-origin").iter();
    let (Some(origin), None) = (origins.next(), origins.next()) else {
        return CorsResult::NotAllowed {};
    };
    let origin = trim(origin.as_bytes());
    if origin == b"*" {
        return CorsResult::AnySite {};
    }
    if origin != sent.as_bytes() {
        return CorsResult::NotAllowed {};
    }
    let mut credentials = headers.get_all("access-control-allow-credentials").iter();
    let credentials = matches!(
        (credentials.next(), credentials.next()),
        (Some(value), None) if trim(value.as_bytes()) == b"true"
    );
    let vary_origin = headers.get_all("vary").iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|token| token == "*" || token.eq_ignore_ascii_case("origin"))
        })
    });
    CorsResult::Allowed {
        credentials,
        vary_origin,
    }
}

impl CorsResult {
    /// A script of the origin sent may read the response.
    pub(crate) const fn allows(&self) -> bool {
        matches!(self, Self::Allowed { .. } | Self::AnySite {})
    }
}

impl CorsProbe {
    /// One row for each request, with a row for the requests not sent.
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let fill =
            |key: &str, values: &[(&str, String)]| language.filled(key, values.iter().cloned());
        let mut rows = Vec::new();
        for answer in &self.answers {
            let label = match answer.test {
                CorsTest::OtherSite => "corsProbe.otherSite",
                CorsTest::Null => "corsProbe.null",
                CorsTest::Prefix => "corsProbe.prefix",
                CorsTest::Http => "corsProbe.http",
            };
            let result = match &answer.result {
                CorsResult::Failed { key } => {
                    rows.push((
                        label,
                        fill(
                            "corsProbe.noAnswer",
                            &[
                                ("origin", answer.origin.clone()),
                                ("reason", language.text(key).to_owned()),
                            ],
                        ),
                    ));
                    continue;
                }
                CorsResult::Allowed {
                    credentials: true, ..
                } => "corsProbe.allowedCredentials",
                CorsResult::Allowed { .. } => "corsProbe.allowed",
                CorsResult::AnySite {} => "corsProbe.anySite",
                CorsResult::NotAllowed {} => "corsProbe.notAllowed",
                CorsResult::Redirect {} => "corsProbe.redirect",
                CorsResult::RateLimited {} => "corsProbe.rateLimited",
            };
            let mut value = fill(
                "corsProbe.answer",
                &[
                    ("origin", answer.origin.clone()),
                    ("result", language.text(result).to_owned()),
                    (
                        "status",
                        answer.status.map(|s| s.to_string()).unwrap_or_default(),
                    ),
                ],
            );
            if matches!(
                answer.result,
                CorsResult::Allowed {
                    vary_origin: false,
                    ..
                }
            ) {
                value.push(' ');
                value.push_str(language.text("corsProbe.noVary"));
            }
            rows.push((label, value));
        }
        let rest = match self.answers.last() {
            Some(last) if self.answers.len() == 1 && last.result.allows() => {
                Some("corsProbe.restNotSent")
            }
            // The preflight comes after all of them, so something was always left.
            Some(last) if last.status == Some(SLOW_DOWN) => Some("corsProbe.restRateLimited"),
            _ => None,
        };
        if let Some(key) = rest {
            rows.push(("corsProbe.rest", language.text(key).to_owned()));
        }
        rows.extend(self.preflight.as_ref().map(|asked| asked.row(language)));
        rows
    }

    /// A probe this audit can produce: the tests in order, each with its own kind
    /// of origin, no other GET after an unrelated site was allowed and nothing after a 429.
    pub(crate) fn valid(&self) -> bool {
        let Some(first) = self.answers.first() else {
            return false;
        };
        first.test == CorsTest::OtherSite
            && self
                .answers
                .windows(2)
                .all(|pair| pair[0].test < pair[1].test)
            && (!first.result.allows() || self.answers.len() == 1)
            && self.answers[..self.answers.len() - 1]
                .iter()
                .all(|answer| answer.status != Some(SLOW_DOWN))
            && self.answers.iter().all(CorsAnswer::valid)
            && self.preflight.as_ref().is_none_or(|asked| {
                asked.valid()
                    && self
                        .answers
                        .last()
                        .is_some_and(|last| last.status != Some(SLOW_DOWN))
            })
    }
}

impl CorsAnswer {
    fn valid(&self) -> bool {
        let origin = match self.test {
            CorsTest::OtherSite => self.origin == OTHER_SITE,
            CorsTest::Null => self.origin == "null",
            CorsTest::Prefix => {
                self.origin.starts_with("https://")
                    && self.origin.ends_with(LOOK_ALIKE_SUFFIX)
                    && supported_origin(&self.origin)
            }
            CorsTest::Http => self.origin.starts_with("http://") && supported_origin(&self.origin),
        };
        let status = match (&self.result, self.status) {
            (CorsResult::Failed { key }, None) => {
                crate::text::resource_key(key, "error.").is_some()
            }
            (CorsResult::Failed { .. }, Some(_)) | (_, None) => false,
            (CorsResult::Redirect {}, Some(code)) => is_redirect(code),
            (CorsResult::RateLimited {}, Some(code)) => code == SLOW_DOWN,
            (CorsResult::NotAllowed {}, Some(SLOW_DOWN)) => false,
            (_, Some(code)) => (100..=599).contains(&code) && !is_redirect(code),
        };
        origin && status
    }
}

#[cfg(test)]
mod tests;
