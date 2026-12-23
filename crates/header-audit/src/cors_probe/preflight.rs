//! The question a browser asks before a script of another site sends something a form
//! cannot: one OPTIONS request, which changes nothing on the site (RFC 9110 section
//! 9.2.1). It asks for a POST with JSON, the usual way to change data, and the answer
//! also tells about PUT, PATCH and DELETE. Those are never sent.

use super::{CorsResult, OTHER_SITE, SLOW_DOWN, is_redirect, read};
use crate::{AuditError, DEADLINE, text::Language, transport_error, validate_headers};
use reqwest::{
    Method, Url,
    blocking::Client,
    header::{HeaderMap, HeaderName},
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Preflight {
    /// The HTTP status, when a response came.
    pub status: Option<u16>,
    pub result: PreflightResult,
}

/// What a browser would let a script of another site send, by the preflight of Fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum PreflightResult {
    Allowed {
        /// Together with the visitor's cookies.
        credentials: bool,
        /// A POST with JSON.
        json: bool,
        methods: Vec<ChangeMethod>,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    NotAllowed {},
    /// A redirect, which a browser does not follow here.
    Redirect {},
    /// 429: the site asked to slow down, so the answer tells nothing about CORS.
    RateLimited {},
    /// No usable response.
    Failed {
        key: String,
    },
}

/// A method a form cannot send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ChangeMethod {
    Put,
    Patch,
    Delete,
}

impl ChangeMethod {
    const ALL: [Self; 3] = [Self::Put, Self::Patch, Self::Delete];

    const fn name(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// Asks `target` as an unrelated site, within the time the other CORS requests left.
pub(super) fn ask(client: &Client, target: &Url, started: Instant) -> Preflight {
    send(client, target, started).unwrap_or_else(|error| Preflight {
        status: None,
        result: PreflightResult::Failed {
            key: error.key().to_owned(),
        },
    })
}

fn send(client: &Client, target: &Url, started: Instant) -> Result<Preflight, AuditError> {
    let remaining = DEADLINE
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or(AuditError::Timeout)?;
    let response = client
        .request(Method::OPTIONS, target.clone())
        .timeout(remaining)
        .header("accept", "*/*")
        .header("origin", OTHER_SITE)
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .send()
        .map_err(transport_error)?;
    validate_headers(response.headers())?;
    let status = response.status().as_u16();
    let result = match status {
        SLOW_DOWN => PreflightResult::RateLimited {},
        200..=299 => judge(response.headers()),
        _ if is_redirect(status) => PreflightResult::Redirect {},
        _ => PreflightResult::NotAllowed {},
    };
    Ok(Preflight {
        status: Some(status),
        result,
    })
}

/// The rules of the CORS-preflight fetch in Fetch, for a request with cookies first. A
/// star in a list covers everything, but only without cookies.
pub(crate) fn judge(headers: &HeaderMap) -> PreflightResult {
    let cookies = match read(headers, OTHER_SITE) {
        CorsResult::Allowed { credentials, .. } => credentials,
        CorsResult::AnySite {} => false,
        _ => return PreflightResult::NotAllowed {},
    };
    let (Some(methods), Some(names)) = (
        listed(headers, "access-control-allow-methods", |item| {
            Method::from_bytes(item).ok()
        }),
        listed(headers, "access-control-allow-headers", |item| {
            HeaderName::from_bytes(item).ok()
        }),
    ) else {
        return PreflightResult::NotAllowed {};
    };
    let may_send = |credentials: bool| {
        let star = |found: bool| found && !credentials;
        let json = names.iter().any(|name| name == "content-type")
            || star(names.iter().any(|name| name == "*"));
        let every_method = star(methods.iter().any(|method| method.as_str() == "*"));
        let methods: Vec<_> = ChangeMethod::ALL
            .into_iter()
            .filter(|one| every_method || methods.iter().any(|m| m.as_str() == one.name()))
            .collect();
        (json || !methods.is_empty()).then_some(PreflightResult::Allowed {
            credentials,
            json,
            methods,
        })
    };
    cookies
        .then(|| may_send(true))
        .flatten()
        .or_else(|| may_send(false))
        .unwrap_or(PreflightResult::NotAllowed {})
}

/// The items of a list header, or none when one of them is no token. A browser then
/// refuses the whole answer.
fn listed<T>(headers: &HeaderMap, name: &str, read: impl Fn(&[u8]) -> Option<T>) -> Option<Vec<T>> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|item| !item.is_empty())
        .map(read)
        .collect()
}

impl Preflight {
    pub(super) fn row(&self, language: Language) -> (&'static str, String) {
        let value = match &self.result {
            PreflightResult::Failed { key } => language.filled(
                "corsProbe.noAnswer",
                [
                    ("origin", OTHER_SITE.to_owned()),
                    ("reason", language.text(key).to_owned()),
                ],
            ),
            result => language.filled(
                "corsProbe.answer",
                [
                    ("origin", OTHER_SITE.to_owned()),
                    ("result", result.text(language)),
                    (
                        "status",
                        self.status.map(|s| s.to_string()).unwrap_or_default(),
                    ),
                ],
            ),
        };
        ("corsProbe.preflight", value)
    }

    pub(super) fn valid(&self) -> bool {
        match (&self.result, self.status) {
            (PreflightResult::Failed { key }, None) => {
                crate::text::resource_key(key, "error.").is_some()
            }
            (PreflightResult::Failed { .. }, Some(_)) | (_, None) => false,
            (PreflightResult::Redirect {}, Some(code)) => is_redirect(code),
            (PreflightResult::RateLimited {}, Some(code)) => code == SLOW_DOWN,
            (PreflightResult::Allowed { json, methods, .. }, Some(code)) => {
                (200..=299).contains(&code)
                    && (*json || !methods.is_empty())
                    && methods.windows(2).all(|pair| pair[0] < pair[1])
            }
            (PreflightResult::NotAllowed {}, Some(code)) => {
                (100..=599).contains(&code) && code != SLOW_DOWN && !is_redirect(code)
            }
        }
    }
}

impl PreflightResult {
    fn text(&self, language: Language) -> String {
        match self {
            Self::Allowed {
                credentials,
                json,
                methods,
            } => {
                let json = json.then(|| language.text("corsProbe.json"));
                let what: Vec<_> = json
                    .into_iter()
                    .chain(methods.iter().map(|method| method.name()))
                    .collect();
                let key = if *credentials {
                    "corsProbe.maySendCredentials"
                } else {
                    "corsProbe.maySend"
                };
                language.filled(key, [("what", what.join(", "))])
            }
            Self::Redirect {} => language.text("corsProbe.redirect").to_owned(),
            Self::RateLimited {} => language.text("corsProbe.rateLimited").to_owned(),
            Self::NotAllowed {} | Self::Failed { .. } => {
                language.text("corsProbe.mayNotSend").to_owned()
            }
        }
    }
}
