//! Bounded, read-only viewing of saved schema 3 scans.
//! Validation establishes a supported representation, not an authentic audit.

use crate::{
    Finding, InspectionFailure, ObservedHsts, ObservedSettings, Report, Status,
    auth::RequestAuthentication,
    certificate::CertificateSummary,
    evidence::SettingFact,
    protocol::Http3Probe,
    scan::{MAX_SCAN_ADDRESSES, SCHEMA_VERSION, ScanEntry, ScanOutcome, ScanRun},
    text::resource_key,
};
use reqwest::Url;
use serde::{Deserialize, de::IgnoredAny};
use std::path::Path;

/// The budget of one address in a saved scan. It grows with the report so the
/// largest audit still saves.
pub const MAX_REPORT_BYTES: usize = 524_288;
/// A saved scan with every address at its budget.
pub const MAX_IMPORT_BYTES: usize = MAX_REPORT_BYTES * MAX_SCAN_ADDRESSES;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Read,
    TooLarge,
    Invalid,
    /// The file is a scan project, which holds settings, not results.
    Project,
    /// A report a shell wrote in UTF-16, not a damaged one.
    Utf16,
}

impl ImportError {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Read => "error.importRead",
            Self::TooLarge => "error.importLimit",
            Self::Invalid => "error.importInvalid",
            Self::Project => "error.importIsProject",
            Self::Utf16 => "error.importUtf16",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputScan {
    schema_version: u8,
    authentication: RequestAuthentication,
    entries: Vec<InputEntry>,
}

/// Only the number of entries, read without keeping any of their contents.
#[derive(Deserialize)]
struct InputShape {
    entries: Vec<IgnoredAny>,
}

/// A scan project has addresses where a saved scan has entries.
#[derive(Deserialize)]
struct ProjectShape {
    #[serde(rename = "addresses")]
    _addresses: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputEntry {
    address: String,
    report: Option<Box<InputReport>>,
    failure: Option<InputFailure>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputFailure {
    key: String,
    initial_origin_probe: Option<Http3Probe>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputReport {
    settings: InputSettings,
    http_version: Option<crate::protocol::HttpVersion>,
    http3_probe: crate::protocol::Http3Probe,
    authentication: RequestAuthentication,
    origin: String,
    http_status: u16,
    redirects_followed: u8,
    redirect_stopped: bool,
    header_count: u16,
    elapsed_ms: u64,
    findings: Vec<InputFinding>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputSettings {
    permission_policies: Option<crate::evidence::PermissionPolicies>,
    csp: Option<crate::CspInventory>,
    certificate: Option<CertificateSummary>,
    redirect_to: Option<String>,
    old_tls: Option<crate::old_tls::OldTls>,
    http_entry: Option<crate::http_entry::HttpEntry>,
    page: Option<crate::page::PageContent>,
    reporting: Option<crate::Reporting>,
    integrity_policy: Option<crate::IntegrityPolicies>,
    security_txt: Option<crate::security_txt::SecurityTxt>,
    caa: Option<crate::caa::Caa>,
    dnssec: Option<crate::dnssec::Dnssec>,
    ipv6: Option<crate::ipv6::Ipv6>,
    mail: Option<crate::mail::Mail>,
    mta_sts: Option<crate::mta_sts::MtaSts>,
    preload_list: Option<crate::preload_list::PreloadList>,
    cors_origin: Option<String>,
    cors_exposure: Option<crate::CorsExposure>,
    cors_requests: Option<crate::CorsRequestLists>,
    cors_max_age: Option<crate::CorsMaxAge>,
    cors_probe: Option<crate::cors_probe::CorsProbe>,
    exposed_files: Option<crate::exposed_files::ExposedFiles>,
    facts: Vec<InputFact>,
    hsts: Option<ObservedHsts>,
    nosniff: Option<String>,
    content_type: Option<crate::DeclaredContentType>,
    framing: Option<String>,
    cookies: Option<crate::CookieInventory>,
    disclosure: Option<crate::DisclosureInventory>,
    cache: Option<crate::CachePolicy>,
    legacy: Option<crate::LegacyHeaders>,
    isolation: Option<crate::IsolationPolicies>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputFact {
    label_key: String,
    value_key: String,
}

/// Permissions and CORS request lists have structured fields, never facts.
fn structured_label(label: &str) -> bool {
    label.starts_with("fact.permissions.")
        || matches!(label, "fact.cors.methods" | "fact.cors.headers")
}

impl InputSettings {
    /// What the DNS says about the site and its domain.
    fn dns_valid(&self) -> bool {
        self.caa.as_ref().is_none_or(|c| c.valid())
            && self.dnssec.as_ref().is_none_or(|d| d.valid())
            && self.ipv6.as_ref().is_none_or(|i| i.valid())
            && self.mail.as_ref().is_none_or(|m| m.valid())
            && self.mta_sts.as_ref().is_none_or(|m| m.valid())
    }

    fn validate(self) -> Result<ObservedSettings, ImportError> {
        if self.facts.len() > 200
            || self.facts.iter().any(|f| structured_label(&f.label_key))
            || self
                .cookies
                .as_ref()
                .is_some_and(|cookies| !cookies.valid())
            || self
                .disclosure
                .as_ref()
                .is_some_and(|disclosure| !disclosure.valid())
            || self.cache.as_ref().is_some_and(|cache| !cache.valid())
            || self.legacy.as_ref().is_some_and(|legacy| !legacy.valid())
            || self.isolation.is_some_and(|isolation| !isolation.valid())
            || self
                .content_type
                .as_ref()
                .is_some_and(|declared| !declared.valid())
            || self.cors_max_age.as_ref().is_some_and(|age| !age.valid())
            || self.cors_probe.as_ref().is_some_and(|probe| !probe.valid())
            || self
                .exposed_files
                .as_ref()
                .is_some_and(|files| !files.valid())
            || self
                .cors_exposure
                .as_ref()
                .is_some_and(|exposure| !exposure.valid(false))
            || self
                .cors_requests
                .as_ref()
                .is_some_and(|lists| !lists.valid())
            || self
                .permission_policies
                .as_ref()
                .is_some_and(|policies| !policies.valid())
            || self
                .csp
                .as_ref()
                .is_some_and(|inventory| !inventory.valid())
            || self
                .hsts
                .as_ref()
                .and_then(|h| h.max_age_seconds.as_ref())
                .is_some_and(|s| !crate::evidence::valid_seconds(s))
            || self
                .cors_origin
                .as_ref()
                .is_some_and(|s| !crate::rules::cors::supported_origin(s))
            || self
                .certificate
                .as_ref()
                .is_some_and(|c| !c.valid_for_display())
            || self
                .redirect_to
                .as_ref()
                .is_some_and(|to| !crate::http_entry::saved_address(to))
            || self.old_tls.is_some_and(|old| !old.valid())
            || self.http_entry.as_ref().is_some_and(|e| !e.valid())
            || self.page.as_ref().is_some_and(|p| !p.valid())
            || self.reporting.as_ref().is_some_and(|r| !r.valid())
            || self.integrity_policy.as_ref().is_some_and(|p| !p.valid())
            || self.security_txt.as_ref().is_some_and(|s| !s.valid())
            || !self.dns_valid()
            || self.preload_list.as_ref().is_some_and(|l| !l.valid())
        {
            return Err(ImportError::Invalid);
        }
        let facts = self
            .facts
            .iter()
            .map(|fact| {
                Ok(SettingFact::new(
                    resource_key(&fact.label_key, "fact.").ok_or(ImportError::Invalid)?,
                    resource_key(&fact.value_key, "value.").ok_or(ImportError::Invalid)?,
                ))
            })
            .collect::<Result<_, ImportError>>()?;
        fn select(
            input: Option<String>,
            allowed: &[&'static str],
        ) -> Result<Option<&'static str>, ImportError> {
            input
                .map(|v| {
                    allowed
                        .iter()
                        .copied()
                        .find(|s| *s == v)
                        .ok_or(ImportError::Invalid)
                })
                .transpose()
        }
        Ok(ObservedSettings {
            permission_policies: self.permission_policies,
            csp: self.csp,
            facts,
            certificate: self.certificate,
            redirect_to: self.redirect_to,
            old_tls: self.old_tls,
            http_entry: self.http_entry,
            page: self.page,
            reporting: self.reporting,
            integrity_policy: self.integrity_policy,
            security_txt: self.security_txt,
            caa: self.caa,
            dnssec: self.dnssec,
            ipv6: self.ipv6,
            mail: self.mail,
            mta_sts: self.mta_sts,
            preload_list: self.preload_list,
            cors_origin: self.cors_origin,
            cors_exposure: self.cors_exposure,
            cors_requests: self.cors_requests,
            cors_max_age: self.cors_max_age,
            cors_probe: self.cors_probe,
            exposed_files: self.exposed_files,
            content_type: self.content_type,
            hsts: self.hsts,
            nosniff: select(
                self.nosniff,
                &[
                    "observed.absent",
                    "observed.repeated",
                    "observed.nosniffInvalid",
                ],
            )?,
            framing: select(
                self.framing,
                &["observed.xfoDeny", "observed.xfoSameOrigin"],
            )?,
            cookies: self.cookies,
            disclosure: self.disclosure,
            cache: self.cache,
            legacy: self.legacy,
            isolation: self.isolation,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputFinding {
    id: String,
    status: Status,
    title_key: String,
    detail_key: String,
    guidance_key: String,
}

/// Reads at most the limit plus one byte, even if the file grows after metadata.
/// Use regular files in a directory you control. Filesystem calls have no deadline.
pub fn load_scan(path: &Path) -> Result<ScanRun, ImportError> {
    // The file may contain an explicitly exported token. Discard it during
    // deserialization and clear the owned input buffer when viewing finishes.
    // The buffer never grows, so no earlier copy is left behind.
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(MAX_IMPORT_BYTES + 1));
    crate::files::read_limited(path, MAX_IMPORT_BYTES, &mut bytes).map_err(
        |error| match error {
            crate::files::ReadError::Read => ImportError::Read,
            crate::files::ReadError::TooLarge => ImportError::TooLarge,
        },
    )?;
    parse_scan(&bytes)
}

/// Unknown fields are ignored for viewing. Callers must not export this projection
/// as a new audit or rewrite the source file, which may contain unsupported fields.
pub fn parse_scan(bytes: &[u8]) -> Result<ScanRun, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge);
    }
    if crate::files::is_utf16(bytes) {
        return Err(ImportError::Utf16);
    }
    // Validate even strings inside ignored fields. Accept an optional UTF-8 BOM.
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::Invalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Count the entries first, so each one keeps the budget of a single report
    // before any of them is read into memory.
    let shape: InputShape = serde_json::from_str(text).map_err(|_| {
        if serde_json::from_str::<ProjectShape>(text).is_ok() {
            ImportError::Project
        } else {
            ImportError::Invalid
        }
    })?;
    if shape.entries.is_empty() || shape.entries.len() > MAX_SCAN_ADDRESSES {
        return Err(ImportError::Invalid);
    }
    if bytes.len() > MAX_REPORT_BYTES * shape.entries.len() {
        return Err(ImportError::TooLarge);
    }
    let input: InputScan = serde_json::from_str(text).map_err(|_| ImportError::Invalid)?;
    if input.schema_version != SCHEMA_VERSION || input.entries.len() != shape.entries.len() {
        return Err(ImportError::Invalid);
    }
    let mut entries: Vec<ScanEntry> = Vec::with_capacity(input.entries.len());
    let mut token_origin = None;
    for entry in input.entries {
        let url = address(&entry.address)?;
        if entries.iter().any(|seen| seen.address == entry.address) {
            return Err(ImportError::Invalid);
        }
        if input.authentication == RequestAuthentication::Bearer {
            let origin = url.origin();
            if url.scheme() != "https"
                || *token_origin.get_or_insert_with(|| origin.clone()) != origin
            {
                return Err(ImportError::Invalid);
            }
        }
        let outcome = match (entry.report, entry.failure) {
            (Some(report), None) => ScanOutcome::Report(Box::new(validate_report(*report, &url)?)),
            (None, Some(failure)) => ScanOutcome::Failure(validate_failure(failure, &url)?),
            _ => return Err(ImportError::Invalid),
        };
        if entry_authentication(&outcome).is_some_and(|mode| mode != input.authentication) {
            return Err(ImportError::Invalid);
        }
        entries.push(ScanEntry {
            address: entry.address,
            outcome,
        });
    }
    Ok(ScanRun {
        schema_version: input.schema_version,
        authentication: input.authentication,
        entries,
    })
}

fn entry_authentication(outcome: &ScanOutcome) -> Option<RequestAuthentication> {
    match outcome {
        ScanOutcome::Report(report) => Some(report.authentication),
        ScanOutcome::Failure(_) => None,
    }
}

/// A canonical HTTP(S) address without credentials, query or fragment.
fn address(value: &str) -> Result<Url, ImportError> {
    if value.len() > crate::MAX_TARGET_BYTES {
        return Err(ImportError::Invalid);
    }
    let url = Url::parse(value).map_err(|_| ImportError::Invalid)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.as_str() != value
    {
        return Err(ImportError::Invalid);
    }
    Ok(url)
}

fn validate_failure(input: InputFailure, address: &Url) -> Result<InspectionFailure, ImportError> {
    let key = resource_key(&input.key, "error.").ok_or(ImportError::Invalid)?;
    // The audit checks HTTP/3 after a failure only for an HTTPS address.
    if input.initial_origin_probe.is_some_and(|probe| {
        address.scheme() != "https"
            || !matches!(
                probe,
                Http3Probe::Confirmed | Http3Probe::Unconfirmed | Http3Probe::TimedOut
            )
    }) {
        return Err(ImportError::Invalid);
    }
    Ok(InspectionFailure {
        key,
        initial_origin_probe: input.initial_origin_probe,
    })
}

fn validate_report(input: InputReport, address: &Url) -> Result<Report, ImportError> {
    if !(100..=599).contains(&input.http_status)
        || input.redirects_followed > 5
        || input.header_count as usize > crate::MAX_FIELDS
        || input.elapsed_ms > MAX_SAFE_INTEGER
        || input.origin.len() > 4096
    {
        return Err(ImportError::Invalid);
    }
    let origin = Url::parse(&input.origin).map_err(|_| ImportError::Invalid)?;
    let valid_probe = match input.http3_probe {
        Http3Probe::RequiresHttps => origin.scheme() == "http",
        Http3Probe::Confirmed | Http3Probe::TimedOut | Http3Probe::Unconfirmed => {
            origin.scheme() == "https"
        }
        Http3Probe::NotTested => true,
    };
    // The audit ends at the address's origin, or after a same-host upgrade to HTTPS
    // when no token was sent.
    let reachable = match input.authentication {
        RequestAuthentication::Bearer => address.origin() == origin.origin(),
        RequestAuthentication::None => crate::redirect_allowed(address, &origin),
    };
    if !matches!(origin.scheme(), "http" | "https")
        || !valid_probe
        || !reachable
        || origin.origin().ascii_serialization() != input.origin
        || (input.authentication == RequestAuthentication::Bearer
            && (origin.scheme() != "https" || input.redirects_followed != 0))
    {
        return Err(ImportError::Invalid);
    }
    // Only an audit that stopped at a redirect knows where it leads.
    if input.settings.redirect_to.is_some() && !input.redirect_stopped {
        return Err(ImportError::Invalid);
    }
    if input.findings.len() != crate::check_ids().len() {
        return Err(ImportError::Invalid);
    }
    let mut findings: Vec<Finding> = Vec::with_capacity(crate::check_ids().len());
    for item in input.findings {
        let title_key = resource_key(&item.title_key, "check.").ok_or(ImportError::Invalid)?;
        let id = title_key
            .strip_prefix("check.")
            .ok_or(ImportError::Invalid)?;
        if id != item.id
            || findings.iter().any(|finding| finding.id == id)
            || !crate::check_ids().contains(&id)
        {
            return Err(ImportError::Invalid);
        }
        findings.push(Finding {
            id,
            status: item.status,
            title_key,
            detail_key: resource_key(&item.detail_key, "detail.").ok_or(ImportError::Invalid)?,
            guidance_key: resource_key(&item.guidance_key, "guidance.")
                .ok_or(ImportError::Invalid)?,
        });
    }
    Ok(Report {
        settings: input.settings.validate()?,
        http_version: input.http_version,
        http3_probe: input.http3_probe,
        authentication: input.authentication,
        origin: input.origin,
        http_status: input.http_status,
        redirects_followed: input.redirects_followed.into(),
        redirect_stopped: input.redirect_stopped,
        header_count: input.header_count.into(),
        elapsed_ms: input.elapsed_ms.into(),
        findings,
    })
}
