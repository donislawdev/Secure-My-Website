//! One bounded HTTP observation shared by the desktop application and CLI.
//! The target document is never executed. Only the HTML of the final page is
//! read, within the limits of `page`.

#![forbid(unsafe_code)]

pub mod accepted;
pub mod auth;
pub mod caa;
pub mod certificate;
mod checks;
pub mod comparison;
pub mod cors_probe;
mod dns;
pub mod dnssec;
mod domain_name;
pub mod evidence;
pub mod export;
pub mod exposed_files;
pub mod files;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
pub mod http_entry;
pub mod import;
mod internet;
pub mod ipv6;
pub mod mail;
pub mod mta_sts;
pub mod old_tls;
pub mod page;
pub mod pages;
pub mod preload_list;
pub mod security_txt;

pub use rules::integrity_policy::{Destination, IntegrityPolicies, IntegrityPolicy};
pub use rules::reporting::{ReportSource, ReportTarget, Reporting};
pub mod project;
pub mod protocol;
pub mod render;
mod rules;
mod saved;
pub mod scan;
mod status_marks;
pub mod text;
mod tls;

#[cfg(test)]
mod auth_transport_tests;
#[cfg(test)]
mod social_preview;
#[cfg(test)]
mod test_support;

use auth::{BearerToken, RequestAuthentication};
use reqwest::{
    Url,
    blocking::Client,
    header::{CONNECTION, HeaderMap, HeaderValue},
    redirect::Policy,
    retry,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub use checks::check_ids;
pub use rules::cache::{
    CachePolicy, Directive as CacheDirective, Note as CacheNote, Reuse as CacheReuse,
};
pub use rules::content_type::DeclaredContentType;
pub use rules::cookies::{
    Channel as CookieChannel, CookieInventory, CookieNote, CookieRecord, Effect as CookieEffect,
    PathScope as CookiePath, SameSite as CookieSameSite,
};
pub use rules::cors::exposure::CorsExposure;
pub use rules::cors::max_age::CorsMaxAge;
pub use rules::cors::{request_lists::CorsRequestLists, token_list::CorsTokenList};
pub use rules::csp::inventory::{
    CspInventory, HostSource as CspHostSource, Policy as CspPolicy, PolicyList,
};
pub use rules::disclosure::{DisclosureInventory, DisclosureRecord, Reveals as DisclosureReveals};
pub use rules::evaluate;
pub use rules::isolation::{
    IsolationDeclaration, IsolationHeader, IsolationPolicies, IsolationValue,
};
pub use rules::legacy::{LegacyHeader, LegacyHeaders, XssMode, XssProtection};
pub use tls::TlsFailure;

pub const MAX_FIELDS: usize = 128;
pub const MAX_HEADER_BYTES: usize = 65_536;
pub const MAX_VALUE_BYTES: usize = 16_384;
pub(crate) const MAX_REDIRECTS: usize = 5;
pub(crate) const MAX_TARGET_BYTES: usize = 4096;
const DEADLINE: Duration = Duration::from_secs(15);
/// What a browser asks for when it opens a page.
const ACCEPT: &str = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Pass,
    Warning,
    Review,
    Info,
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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
    pub settings: ObservedSettings,
    /// None for a protocol version this build does not name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_version: Option<protocol::HttpVersion>,
    pub http3_probe: protocol::Http3Probe,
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

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_policies: Option<evidence::PermissionPolicies>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csp: Option<CspInventory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cors_exposure: Option<CorsExposure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cors_requests: Option<CorsRequestLists>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cors_max_age: Option<CorsMaxAge>,
    /// What the address answered to requests as other sites, for an https address
    /// in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cors_probe: Option<cors_probe::CorsProbe>,
    /// What the origin the audit ended on answered when asked for files that
    /// should never be public. Only when the scan was asked to look for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposed_files: Option<exposed_files::ExposedFiles>,
    /// Where the redirect the audit stopped at leads, without query and fragment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    pub cors_origin: Option<String>,
    pub certificate: Option<certificate::CertificateSummary>,
    /// Whether the server still takes TLS 1.1 and 1.0, for an https address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_tls: Option<old_tls::OldTls>,
    /// What http://<host>/ answered, for an https address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_entry: Option<http_entry::HttpEntry>,
    /// How much of the HTML of the page was checked, when it was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<page::PageContent>,
    /// Where the page asks browsers to send reports, when it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reporting: Option<Reporting>,
    /// Integrity-Policy and its Report-Only version, when the page sends them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_policy: Option<IntegrityPolicies>,
    /// The site's security.txt, for an https address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_txt: Option<security_txt::SecurityTxt>,
    /// Who may issue certificates for the host, for an https address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caa: Option<caa::Caa>,
    /// The keys of the domain, for an address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<dnssec::Dnssec>,
    /// The IPv6 addresses of the host, for an address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<ipv6::Ipv6>,
    /// The SPF and DMARC records of the domain, for an address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mail: Option<mail::Mail>,
    /// Whether mail to the domain has to be encrypted, for an address in a scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mta_sts: Option<mta_sts::MtaSts>,
    /// Whether the host is on the HSTS preload list. Only when the scan was asked to
    /// ask about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preload_list: Option<preload_list::PreloadList>,
    pub facts: Vec<evidence::SettingFact>,
    pub hsts: Option<ObservedHsts>,
    pub nosniff: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<DeclaredContentType>,
    pub framing: Option<&'static str>,
    /// Absent when no response of the audit set a cookie.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookies: Option<CookieInventory>,
    /// Absent when no response of the audit sent an inspected header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosure: Option<DisclosureInventory>,
    /// What the final response lets caches do. Every audit records it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<CachePolicy>,
    /// Absent when the final response sent no outdated security header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy: Option<LegacyHeaders>,
    /// The cross-origin isolation headers of the final response. Every audit
    /// that assesses response headers records it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation: Option<IsolationPolicies>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedHsts {
    /// Decimal digits preserve all u64 values in JavaScript. None means overflow.
    pub max_age_seconds: Option<String>,
    pub include_subdomains: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    InvalidUrl,
    Timeout,
    TlsSetup,
    Tls(TlsFailure),
    Connection,
    Response,
    HeadersLimit,
    RedirectLimit,
    RedirectLoop,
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
            Self::TlsSetup => "error.tlsSetup",
            Self::Tls(failure) => failure.key(),
            Self::Connection => "error.connection",
            Self::Response => "error.response",
            Self::HeadersLimit => "error.headersLimit",
            Self::RedirectLimit => "error.redirectLimit",
            Self::RedirectLoop => "error.redirectLoop",
            Self::RedirectInvalid => "error.redirectInvalid",
            Self::InvalidToken => "error.invalidToken",
            Self::TokenInput => "error.tokenInput",
            Self::BearerRequiresHttps => "error.bearerHttps",
        }
    }
}

pub fn parse_target(input: &str) -> Result<Url, AuditError> {
    if input.len() > MAX_TARGET_BYTES || input.chars().any(char::is_control) {
        return Err(AuditError::InvalidUrl);
    }
    let input = input.trim();
    if input.is_empty() {
        return Err(AuditError::InvalidUrl);
    }
    let candidate = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    validate_http_target(Url::parse(&candidate).map_err(|_| AuditError::InvalidUrl)?)
}

fn validate_http_target(mut url: Url) -> Result<Url, AuditError> {
    if !matches!(url.scheme(), "http" | "https")
        || !url.host_str().is_some_and(domain_name::can_exist)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(AuditError::InvalidUrl);
    }
    url.set_fragment(None);
    Ok(url)
}

pub(crate) fn redirect_destination(
    from: &Url,
    headers: &HeaderMap,
) -> Result<Option<Url>, AuditError> {
    let mut locations = headers.get_all("location").iter();
    let Some(location) = locations.next() else {
        return Ok(None);
    };
    if locations.next().is_some() {
        return Err(AuditError::RedirectInvalid);
    }
    let value = location
        .to_str()
        .map_err(|_| AuditError::RedirectInvalid)?
        .trim_matches([' ', '\t']);
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(AuditError::RedirectInvalid);
    }
    let next = from.join(value).map_err(|_| AuditError::RedirectInvalid)?;
    if next.as_str().len() > MAX_TARGET_BYTES {
        return Err(AuditError::RedirectInvalid);
    }
    validate_http_target(next)
        .map(Some)
        .map_err(|_| AuditError::RedirectInvalid)
}

pub(crate) fn redirect_allowed(from: &Url, to: &Url) -> bool {
    from.origin() == to.origin()
        || (from.host() == to.host()
            && from.scheme() == "http"
            && to.scheme() == "https"
            && from.port_or_known_default() == Some(80)
            && to.port_or_known_default() == Some(443))
}

pub(crate) fn transport_error(error: reqwest::Error) -> AuditError {
    // Never expose the underlying Error, which may retain the URL or headers.
    if error.is_timeout() {
        AuditError::Timeout
    } else if let Some(failure) = tls::failure(&error) {
        AuditError::Tls(failure)
    } else if error.is_connect() {
        AuditError::Connection
    } else {
        AuditError::Response
    }
}

/// Whether the body is compressed, which no request of this program asks for.
pub(crate) fn encoded(headers: &HeaderMap) -> bool {
    headers.get_all("content-encoding").iter().any(|value| {
        !value
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"identity")
    })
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
    inspect_response(input, None).map(|observed| observed.report)
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectionFailure {
    pub key: &'static str,
    /// The HTTP/3 check of the requested origin, when it ran after the audit failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_origin_probe: Option<protocol::Http3Probe>,
}

impl From<&'static str> for InspectionFailure {
    fn from(key: &'static str) -> Self {
        Self {
            key,
            initial_origin_probe: None,
        }
    }
}

pub fn inspect(
    input: &str,
    token: Option<&BearerToken>,
    probe_http3: bool,
) -> Result<Report, InspectionFailure> {
    let mut probe = protocol::probe_origin;
    inspect_with(
        input,
        token,
        Probes {
            http3: probe_http3
                .then_some(&mut probe as &mut dyn FnMut(&str) -> protocol::Http3Probe),
            host: Some(&mut host_checks),
            domain: Some(&mut domain_checks),
            ipv6: Some(&mut ipv6::probe),
            preload_list: None,
            cors: Some(&mut cors_probe::probe),
            exposed_files: None,
            step: &mut |_| {},
        },
    )
}

/// The requests an audit sends besides its own, each when given. A scan supplies
/// them so it can reuse one result for every address of an origin or host.
pub(crate) struct Probes<'a> {
    /// The HTTP/3 check of an origin.
    pub(crate) http3: Option<&'a mut dyn FnMut(&str) -> protocol::Http3Probe>,
    /// The checks of an https host.
    pub(crate) host: Option<&'a mut dyn FnMut(&Url) -> HostChecks>,
    /// The checks of the registered domain of an origin.
    pub(crate) domain: Option<&'a mut (dyn FnMut(&Url) -> DomainChecks + Send)>,
    /// The IPv6 addresses of the host of an origin.
    pub(crate) ipv6: Option<&'a mut (dyn FnMut(&Url) -> ipv6::Ipv6 + Send)>,
    /// Asks the keeper of the HSTS preload list about the host of an origin.
    pub(crate) preload_list: Option<&'a mut dyn FnMut(&Url) -> preload_list::PreloadList>,
    /// Asks the https address the audit ended on as other sites.
    pub(crate) cors: Option<&'a mut dyn FnMut(&Url) -> cors_probe::Asked>,
    /// Asks the origin the audit ended on for files that should not be public.
    pub(crate) exposed_files: Option<&'a mut ExposedFilesProbe<'a>>,
    /// Told what the audit waits for: before each of the requests above, about the
    /// domain and IPv6 only when their answers are late, and after each request for
    /// exposed files.
    pub(crate) step: &'a mut dyn FnMut(scan::Step),
}

/// Asks the origin of an address for exposed files, the folders its page loads
/// files from whether they list them and the maps of its scripts, telling the
/// step after each request.
pub(crate) type ExposedFilesProbe<'a> = dyn FnMut(
        &Url,
        &exposed_files::PageFiles,
        &mut dyn FnMut(scan::Step),
    ) -> exposed_files::ExposedFiles
    + 'a;

/// The checks that send requests of their own, once per host.
#[derive(Clone)]
pub(crate) struct HostChecks {
    pub(crate) http_entry: http_entry::HttpEntry,
    pub(crate) security_txt: security_txt::SecurityTxt,
    pub(crate) caa: caa::Caa,
    pub(crate) old_tls: old_tls::OldTls,
}

/// Checks http://<host>/, the security.txt, the CAA records and the old TLS versions of
/// `origin`, an https origin. They run side by side, fewer connections than a browser
/// opens to load a page.
pub(crate) fn host_checks(origin: &Url) -> HostChecks {
    std::thread::scope(|scope| {
        let security_txt = scope.spawn(|| security_txt::probe(origin));
        let caa = scope.spawn(|| caa::probe(origin));
        let old_tls = scope.spawn(|| old_tls::probe(origin));
        HostChecks {
            http_entry: http_entry::probe(origin),
            security_txt: finished(security_txt),
            caa: finished(caa),
            old_tls: finished(old_tls),
        }
    })
}

/// What a check that ran beside another one found.
fn finished<T>(check: std::thread::ScopedJoinHandle<'_, T>) -> T {
    check
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// The checks about the domain somebody registered, once per domain.
#[derive(Clone)]
pub(crate) struct DomainChecks {
    pub(crate) mail: mail::Mail,
    pub(crate) mta_sts: mta_sts::MtaSts,
    pub(crate) dnssec: dnssec::Dnssec,
}

/// Asks about the domain of `origin`. The checks run side by side, so DNS servers that
/// stay silent cost the time of one of them.
pub(crate) fn domain_checks(origin: &Url) -> DomainChecks {
    std::thread::scope(|scope| {
        let mail = scope.spawn(|| mail::probe(origin));
        let mta_sts = scope.spawn(|| mta_sts::probe(origin));
        let dnssec = dnssec::probe(origin);
        DomainChecks {
            mail: finished(mail),
            mta_sts: finished(mta_sts),
            dnssec,
        }
    })
}

impl HostChecks {
    fn apply(self, audit: &mut Report) {
        rules::redirect::apply(&mut audit.findings, &self.http_entry);
        rules::securitytxt::apply(&mut audit.findings, &self.security_txt);
        let certificate = audit.settings.certificate.as_ref();
        rules::caa::apply(&mut audit.findings, &self.caa, certificate);
        rules::old_tls::apply(&mut audit.findings, self.old_tls);
        audit.settings.http_entry = Some(self.http_entry);
        audit.settings.security_txt = Some(self.security_txt);
        audit.settings.caa = Some(self.caa);
        audit.settings.old_tls = Some(self.old_tls);
    }
}

impl DomainChecks {
    fn apply(self, audit: &mut Report) {
        rules::mail::apply(&mut audit.findings, &self.mail);
        rules::mta_sts::apply(&mut audit.findings, &self.mta_sts);
        rules::dnssec::apply(&mut audit.findings, &self.dnssec);
        audit.settings.mail = Some(self.mail);
        audit.settings.mta_sts = Some(self.mta_sts);
        audit.settings.dnssec = Some(self.dnssec);
    }
}

/// One audit, with the other requests of `probes`.
pub(crate) fn inspect_with(
    input: &str,
    token: Option<&BearerToken>,
    mut probes: Probes<'_>,
) -> Result<Report, InspectionFailure> {
    let mut observed = inspect_response(input, token).map_err(|error| {
        let mut failure = InspectionFailure::from(error.key());
        if let Some(probe) = probes.http3.as_mut()
            && matches!(
                error,
                AuditError::Connection
                    | AuditError::Timeout
                    | AuditError::Response
                    | AuditError::Tls(_)
            )
            && let Ok(url) = parse_target(input)
            && url.scheme() == "https"
        {
            (probes.step)(scan::Step::Http3);
            failure.initial_origin_probe = Some(probe(&url.origin().ascii_serialization()));
        }
        failure
    })?;
    if let Some(probe) = probes.http3.take() {
        (probes.step)(scan::Step::Http3);
        observed.report.http3_probe = probe(&observed.report.origin);
    }
    if let Ok(origin) = Url::parse(&observed.report.origin) {
        look_around(&mut observed, &origin, &mut probes);
    }
    let Observed {
        report: mut audit,
        target,
        ..
    } = observed;
    let Probes {
        exposed_files,
        step,
        ..
    } = probes;
    // Also over http:// and after a redirect the audit did not follow: the files
    // belong to the origin that answered, not to the page.
    if let Some(check) = exposed_files {
        let page_files = match &audit.settings.page {
            Some(page) if page.end != page::PageEnd::Unreadable => exposed_files::PageFiles::Read {
                folders: page
                    .folders
                    .chosen(exposed_files::MAX_LISTING_FOLDERS)
                    .into(),
                maps: page
                    .source_maps
                    .chosen(exposed_files::MAX_SOURCE_MAPS)
                    .into(),
            },
            _ => exposed_files::PageFiles::NotRead,
        };
        let files = check(&target, &page_files, step);
        rules::exposed_files::apply(&mut audit.findings, &files);
        audit.settings.exposed_files = Some(files);
    }
    Ok(audit)
}

/// The checks about the site of a page that answered. Other servers answer the questions
/// about its domain and its IPv6 addresses, so those run beside the requests to the site.
fn look_around(observed: &mut Observed, origin: &Url, probes: &mut Probes<'_>) {
    let Observed {
        report: audit,
        target,
        nonces,
    } = observed;
    let step = &mut *probes.step;
    std::thread::scope(|scope| {
        // These and the list are about the name, whether or not the page came over https.
        let domain = probes.domain.take();
        let domain = domain.map(|check| scope.spawn(move || check(origin)));
        let ipv6 = probes.ipv6.take();
        let ipv6 = ipv6.map(|check| scope.spawn(move || check(origin)));
        if let Some(check) = probes.host.take()
            && origin.scheme() == "https"
        {
            step(scan::Step::Host);
            check(origin).apply(audit);
        }
        // After the host checks, which settle the HSTS result this one reads.
        if let Some(check) = probes.preload_list.take() {
            step(scan::Step::PreloadList);
            let found = check(origin);
            rules::preload_list::apply(&mut audit.findings, &found);
            audit.settings.preload_list = Some(found);
        }
        // Not after a redirect the audit did not follow: that address is not the page.
        if let Some(check) = probes.cors.take()
            && target.scheme() == "https"
            && !audit.redirect_stopped
        {
            step(scan::Step::Cors);
            let cors_probe::Asked {
                probe,
                nonces: more,
            } = check(target);
            rules::cors::apply_probe(&mut audit.findings, &probe);
            nonces.extend(more);
            if has_a_repeat(nonces) {
                rules::csp::apply_repeated_nonce(&mut audit.findings);
            }
            audit.settings.cors_probe = Some(probe);
        }
        if let Some(domain) = domain {
            if !domain.is_finished() {
                step(scan::Step::Domain);
            }
            finished(domain).apply(audit);
        }
        if let Some(ipv6) = ipv6 {
            if !ipv6.is_finished() {
                step(scan::Step::Ipv6);
            }
            let found = finished(ipv6);
            rules::ipv6::apply(&mut audit.findings, &found);
            audit.settings.ipv6 = Some(found);
        }
    });
}

/// Whether a nonce came back in more than one answer. Each answer lists its own once.
fn has_a_repeat(nonces: &mut [String]) -> bool {
    nonces.sort_unstable();
    nonces.windows(2).any(|pair| pair[0] == pair[1])
}

/// One audit of an address, and what the later checks need from it.
struct Observed {
    report: Report,
    /// The address the audit ended on.
    target: Url,
    /// The nonces of the CSP of the page, never saved.
    nonces: Vec<String>,
}

fn inspect_response(input: &str, token: Option<&BearerToken>) -> Result<Observed, AuditError> {
    let target = parse_target(input)?;
    if token.is_some() && target.scheme() != "https" {
        return Err(AuditError::BearerRequiresHttps);
    }
    let start = Instant::now();
    let chains = tls::IncompleteChains::default();
    let client = client_builder(tls::config_noting(&chains)?)
        .build()
        .map_err(transport_error)?;
    observe(target, token, client, chains, start)
}

/// A client that opens a connection for every request, so what comes with a response is
/// about its own connection.
pub(crate) fn client_builder(tls: rustls::ClientConfig) -> reqwest::blocking::ClientBuilder {
    client_base(tls)
        .retry(retry::never())
        .pool_max_idle_per_host(0)
}

/// A client for many requests to one site. Over HTTP/2 they share a connection, as those
/// of a browser do, which spares a handshake for each. A server that ends the connection
/// says which requests it did not answer, and only those are sent again. Over HTTP/1.1 it
/// ends one without a word, so there every request still has its own.
pub(crate) fn client_for_many(tls: rustls::ClientConfig) -> reqwest::blocking::ClientBuilder {
    // HTTP/2 has no such header, so it never leaves the program there.
    let close = [(CONNECTION, HeaderValue::from_static("close"))];
    client_base(tls)
        .default_headers(close.into_iter().collect())
        .pool_max_idle_per_host(1)
}

fn client_base(tls: rustls::ClientConfig) -> reqwest::blocking::ClientBuilder {
    Client::builder()
        .tls_backend_preconfigured(tls)
        .tls_info(true)
        .redirect(Policy::none())
        .no_proxy()
        .referer(false)
        .http2_max_header_list_size(u32::try_from(MAX_HEADER_BYTES).unwrap_or(u32::MAX))
        .http1_max_headers(MAX_FIELDS)
        .connect_timeout(Duration::from_secs(5))
        .timeout(DEADLINE)
        // The release that sent the request, so a server log can tell which one it was.
        .user_agent(concat!("SecureMyWebsite/", env!("CARGO_PKG_VERSION")))
}

/// The report of [`observe`].
#[cfg(test)]
fn collect(
    target: Url,
    token: Option<&BearerToken>,
    client: Client,
    start: Instant,
) -> Result<Report, AuditError> {
    observe(
        target,
        token,
        client,
        tls::IncompleteChains::default(),
        start,
    )
    .map(|observed| observed.report)
}

/// The audit of `target`. The connections of `client` note incomplete chains in `chains`.
fn observe(
    target: Url,
    token: Option<&BearerToken>,
    client: Client,
    chains: tls::IncompleteChains,
    start: Instant,
) -> Result<Observed, AuditError> {
    let authentication = if token.is_some() {
        RequestAuthentication::Bearer
    } else {
        RequestAuthentication::None
    };
    let mut observed = follow(target, authentication, start, &mut |target, remaining| {
        let mut request = client
            .get(target.clone())
            .timeout(remaining)
            .header("accept", ACCEPT);
        if let Some(token) = &token {
            request = request.header(reqwest::header::AUTHORIZATION, token.header());
        }
        let mut response = request.send().map_err(transport_error)?;
        Ok(Answer {
            status: response.status().as_u16(),
            version: response.version(),
            headers: std::mem::take(response.headers_mut()),
            tls: response.extensions().get().cloned(),
            chains: chains.clone(),
            // The client timeout set above also bounds reading the body.
            body: Box::new(response),
        })
    })?;
    // A site can repeat the token in the address it redirects to.
    let shown = &mut observed.report.settings.redirect_to;
    if let (Some(token), Some(address)) = (token, &shown)
        && token.is_in(address)
    {
        *shown = None;
    }
    Ok(observed)
}

/// One response of the audited site, before its body is read.
struct Answer {
    status: u16,
    version: http::Version,
    headers: HeaderMap,
    tls: Option<reqwest::tls::TlsInfo>,
    chains: tls::IncompleteChains,
    body: Box<dyn std::io::Read>,
}

/// [`observe`] with any way to get an answer, so it can run without a network. `get`
/// hears the address and the time that is left.
fn follow(
    mut target: Url,
    authentication: RequestAuthentication,
    start: Instant,
    get: &mut dyn FnMut(&Url, Duration) -> Result<Answer, AuditError>,
) -> Result<Observed, AuditError> {
    let bearer = authentication == RequestAuthentication::Bearer;
    if bearer && target.scheme() != "https" {
        return Err(AuditError::BearerRequiresHttps);
    }
    // At most MAX_REDIRECTS previous request targets, local to this audit.
    let mut previous_targets = Vec::new();
    let mut chain = rules::Chain::new(authentication);
    loop {
        let remaining = DEADLINE
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(AuditError::Timeout)?;
        let Answer {
            status,
            version,
            headers,
            tls,
            chains,
            body,
        } = get(&target, remaining)?;
        validate_headers(&headers)?;
        let redirects = matches!(status, 301 | 302 | 303 | 307 | 308);
        if redirects
            && !bearer
            && let Some(next) = redirect_destination(&target, &headers)?
            && redirect_allowed(&target, &next)
        {
            if next == target || previous_targets.contains(&next) {
                return Err(AuditError::RedirectLoop);
            }
            if previous_targets.len() == MAX_REDIRECTS {
                return Err(AuditError::RedirectLimit);
            }
            chain.observe_redirect(&target, status, &headers);
            previous_targets.push(target);
            target = next;
            continue;
        }
        // A redirect reaching the report was not followed.
        let entry = previous_targets.first().unwrap_or(&target);
        let mut settings = ObservedSettings::default();
        // Before the rules, because the HTTPS check reads the certificate dates.
        if target.scheme() == "https" {
            certificate::observe(tls.as_ref(), &chains, &mut settings);
        }
        if redirects && let Ok(Some(next)) = redirect_destination(&target, &headers) {
            let address = http_entry::shown(&next);
            settings.redirect_to = http_entry::saved_address(&address).then_some(address);
        }
        if !redirects && rules::reads_page(status, &headers) {
            settings.page = Some(page::read(body, encoded(&headers), &target));
        }
        let nonces = if (200..300).contains(&status) {
            rules::csp::script_nonces(&headers)
        } else {
            Vec::new()
        };
        let findings = rules::evaluate_response(
            entry,
            &target,
            status,
            &headers,
            redirects,
            &mut settings,
            chain,
        )?;
        let report = Report {
            settings,
            http_version: protocol::HttpVersion::from_response(version),
            http3_probe: protocol::Http3Probe::NotTested,
            authentication,
            origin: target.origin().ascii_serialization(),
            http_status: status,
            redirects_followed: previous_targets.len(),
            redirect_stopped: redirects,
            header_count: headers.len(),
            elapsed_ms: start.elapsed().as_millis(),
            findings,
        };
        return Ok(Observed {
            report,
            target,
            nonces,
        });
    }
}
