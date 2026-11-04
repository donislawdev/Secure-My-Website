//! One bounded HTTP observation shared by the desktop application and CLI.
//! The target document is never executed, and response bodies are not consumed.

pub mod auth;
pub mod export;
pub mod import;
mod rules;
pub mod text;

#[cfg(test)]
mod auth_transport_tests;

use auth::{BearerToken, RequestAuthentication};
use reqwest::{Url, blocking::Client, header::HeaderMap, redirect::Policy, retry};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub use rules::evaluate;

pub const MAX_FIELDS: usize = 128;
pub const MAX_HEADER_BYTES: usize = 65_536;
pub const MAX_VALUE_BYTES: usize = 16_384;
const MAX_REDIRECTS: usize = 5;
const DEADLINE: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Pass,
    Warning,
    Review,
    Info,
    NotApplicable,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: &'static str,
    pub status: Status,
    pub title_key: &'static str,
    pub detail_key: &'static str,
    /// A manual next step, not an observed fact or an automatic repair.
    pub guidance_key: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub schema_version: u8,
    /// Credential mode of the request, not proof of identity or authorization.
    pub authentication: RequestAuthentication,
    /// Origin only. Paths, queries, fragments and raw header values are omitted.
    pub origin: String,
    pub http_status: u16,
    pub redirects_followed: usize,
    pub redirect_stopped: bool,
    pub header_count: usize,
    pub elapsed_ms: u128,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    InvalidUrl,
    Timeout,
    Connection,
    Response,
    HeadersLimit,
    RedirectLimit,
    RedirectInvalid,
    InvalidToken,
    TokenInput,
    BearerRequiresHttps,
}

impl AuditError {
    pub const fn key(self) -> &'static str {
        match self {
            Self::InvalidUrl => "error.invalidUrl",
            Self::Timeout => "error.timeout",
            Self::Connection => "error.connection",
            Self::Response => "error.response",
            Self::HeadersLimit => "error.headersLimit",
            Self::RedirectLimit => "error.redirectLimit",
            Self::RedirectInvalid => "error.redirectInvalid",
            Self::InvalidToken => "error.invalidToken",
            Self::TokenInput => "error.tokenInput",
            Self::BearerRequiresHttps => "error.bearerHttps",
        }
    }
}

pub fn parse_target(input: &str) -> Result<Url, AuditError> {
    if input.len() > 4096 || input.chars().any(char::is_control) {
        return Err(AuditError::InvalidUrl);
    }
    let input = input.trim();
    if input.is_empty() || input.len() > 4096 || input.chars().any(char::is_control) {
        return Err(AuditError::InvalidUrl);
    }
    let candidate = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let mut url = Url::parse(&candidate).map_err(|_| AuditError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(AuditError::InvalidUrl);
    }
    url.set_fragment(None);
    Ok(url)
}

fn redirect_allowed(from: &Url, to: &Url) -> bool {
    from.origin() == to.origin()
        || (from.host() == to.host()
            && from.scheme() == "http"
            && to.scheme() == "https"
            && from.port_or_known_default() == Some(80)
            && to.port_or_known_default() == Some(443))
}

fn transport_error(error: reqwest::Error) -> AuditError {
    // Never expose the underlying Error, which may retain the URL or headers.
    if error.is_timeout() {
        AuditError::Timeout
    } else if error.is_connect() {
        AuditError::Connection
    } else {
        AuditError::Response
    }
}

pub fn validate_headers(headers: &HeaderMap) -> Result<(), AuditError> {
    let mut remaining = MAX_HEADER_BYTES;
    let mut count = 0;
    for (name, value) in headers {
        count += 1;
        if count > MAX_FIELDS || value.as_bytes().len() > MAX_VALUE_BYTES {
            return Err(AuditError::HeadersLimit);
        }
        remaining = remaining
            .checked_sub(name.as_str().len())
            .and_then(|n| n.checked_sub(value.as_bytes().len()))
            .ok_or(AuditError::HeadersLimit)?;
    }
    Ok(())
}

/// Performs GETs only for the supplied origin and permitted same-host upgrade.
/// Limits here do not claim to bound allocations made inside the HTTP parser.
pub fn audit(input: &str) -> Result<Report, AuditError> {
    audit_request(input, None)
}

/// Sends the token only to the exact supplied HTTPS URL. No redirects are followed.
pub fn audit_with_bearer(input: &str, token: BearerToken) -> Result<Report, AuditError> {
    audit_request(input, Some(token))
}

fn audit_request(input: &str, token: Option<BearerToken>) -> Result<Report, AuditError> {
    let target = parse_target(input)?;
    if token.is_some() && target.scheme() != "https" {
        return Err(AuditError::BearerRequiresHttps);
    }
    let start = Instant::now();
    collect(
        target,
        token,
        client_builder().build().map_err(transport_error)?,
        start,
    )
}

fn client_builder() -> reqwest::blocking::ClientBuilder {
    Client::builder()
        .redirect(Policy::none())
        .retry(retry::never())
        .no_proxy()
        .referer(false)
        .http1_only()
        .http1_max_headers(MAX_FIELDS)
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(5))
        .timeout(DEADLINE)
        .user_agent("SecureMyWebsite/0.1.0-preview")
}

fn collect(
    mut target: Url,
    token: Option<BearerToken>,
    client: Client,
    start: Instant,
) -> Result<Report, AuditError> {
    let authentication = if token.is_some() {
        RequestAuthentication::Bearer
    } else {
        RequestAuthentication::None
    };
    if token.is_some() && target.scheme() != "https" {
        return Err(AuditError::BearerRequiresHttps);
    }
    let mut followed = 0;
    loop {
        let remaining = DEADLINE
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(AuditError::Timeout)?;
        let mut request = client
            .get(target.clone())
            .timeout(remaining)
            .header("accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
            .header("connection", "close");
        if let Some(token) = &token {
            request = request.header(reqwest::header::AUTHORIZATION, token.header());
        }
        let response = request.send().map_err(transport_error)?;
        validate_headers(response.headers())?;
        let status = response.status().as_u16();
        let redirects = matches!(status, 301 | 302 | 303 | 307 | 308);
        let mut stopped = false;
        if redirects {
            if token.is_some() {
                stopped = true;
            } else {
                if let Some(location) = response.headers().get("location") {
                    if response.headers().get_all("location").iter().count() != 1 {
                        return Err(AuditError::RedirectInvalid);
                    }
                    let next = target
                        .join(location.to_str().map_err(|_| AuditError::RedirectInvalid)?)
                        .map_err(|_| AuditError::RedirectInvalid)?;
                    let next =
                        parse_target(next.as_str()).map_err(|_| AuditError::RedirectInvalid)?;
                    if redirect_allowed(&target, &next) {
                        if followed == MAX_REDIRECTS {
                            return Err(AuditError::RedirectLimit);
                        }
                        followed += 1;
                        target = next;
                        drop(response);
                        continue;
                    }
                }
                stopped = true;
            }
        }
        let findings = evaluate(&target, status, response.headers(), stopped)?;
        return Ok(Report {
            schema_version: 3,
            authentication,
            origin: target.origin().ascii_serialization(),
            http_status: status,
            redirects_followed: followed,
            redirect_stopped: stopped,
            header_count: response.headers().len(),
            elapsed_ms: start.elapsed().as_millis(),
            findings,
        });
    }
}
