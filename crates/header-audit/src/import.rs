//! Bounded, read-only viewing of saved schema 3 reports.
//! Validation establishes a supported representation, not an authentic audit.

use crate::{
    Finding, ObservedHsts, ObservedSettings, Report, Status, auth::RequestAuthentication,
    certificate::CertificateSummary, evidence::SettingFact, text::resource_key,
};
use reqwest::Url;
use serde::Deserialize;
use std::{fs::File, io::Read, path::Path};

/// Saved JSON reports. It grows with the report so the largest audit still saves.
pub const MAX_IMPORT_BYTES: usize = 262_144;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Read,
    TooLarge,
    Invalid,
}

impl ImportError {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Read => "error.importRead",
            Self::TooLarge => "error.importLimit",
            Self::Invalid => "error.importInvalid",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputReport {
    settings: InputSettings,
    schema_version: u8,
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
    cors_origin: Option<String>,
    cors_exposure: Option<crate::CorsExposure>,
    cors_requests: Option<crate::CorsRequestLists>,
    cors_max_age: Option<crate::CorsMaxAge>,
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
            cors_origin: self.cors_origin,
            cors_exposure: self.cors_exposure,
            cors_requests: self.cors_requests,
            cors_max_age: self.cors_max_age,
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
pub fn load_report(path: &Path) -> Result<Report, ImportError> {
    check_metadata(&std::fs::metadata(path).map_err(|_| ImportError::Read)?)?;
    let file = File::open(path).map_err(|_| ImportError::Read)?;
    check_metadata(&file.metadata().map_err(|_| ImportError::Read)?)?;
    // The file may contain an explicitly exported token. Discard it during
    // deserialization and clear the owned input buffer when viewing finishes.
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(MAX_IMPORT_BYTES + 1));
    file.take((MAX_IMPORT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ImportError::Read)?;
    parse_report(&bytes)
}

fn check_metadata(metadata: &std::fs::Metadata) -> Result<(), ImportError> {
    if !metadata.is_file() {
        return Err(ImportError::Read);
    }
    if metadata.len() > MAX_IMPORT_BYTES as u64 {
        return Err(ImportError::TooLarge);
    }
    Ok(())
}

/// Unknown fields are ignored for viewing. Callers must not export this projection
/// as a new audit or rewrite the source file, which may contain unsupported fields.
pub fn parse_report(bytes: &[u8]) -> Result<Report, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge);
    }
    // Validate even strings inside ignored fields. Accept an optional UTF-8 BOM.
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::Invalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let input: InputReport = serde_json::from_str(text).map_err(|_| ImportError::Invalid)?;
    if input.schema_version != 3
        || !(100..=599).contains(&input.http_status)
        || input.redirects_followed > 5
        || input.header_count as usize > crate::MAX_FIELDS
        || input.elapsed_ms > MAX_SAFE_INTEGER
        || input.origin.len() > 4096
    {
        return Err(ImportError::Invalid);
    }
    let origin = Url::parse(&input.origin).map_err(|_| ImportError::Invalid)?;
    use crate::protocol::Http3Probe;
    let valid_probe = match input.http3_probe {
        Http3Probe::RequiresHttps => origin.scheme() == "http",
        Http3Probe::Confirmed | Http3Probe::TimedOut | Http3Probe::Unconfirmed => {
            origin.scheme() == "https"
        }
        Http3Probe::NotTested => true,
    };
    if !matches!(origin.scheme(), "http" | "https")
        || !valid_probe
        || origin.origin().ascii_serialization() != input.origin
        || (input.authentication == RequestAuthentication::Bearer
            && (origin.scheme() != "https" || input.redirects_followed != 0))
    {
        return Err(ImportError::Invalid);
    }
    if input.findings.len() != crate::CHECK_IDS.len() {
        return Err(ImportError::Invalid);
    }
    let mut findings: Vec<Finding> = Vec::with_capacity(crate::CHECK_IDS.len());
    for item in input.findings {
        let title_key = resource_key(&item.title_key, "check.").ok_or(ImportError::Invalid)?;
        let id = title_key
            .strip_prefix("check.")
            .ok_or(ImportError::Invalid)?;
        if id != item.id
            || findings.iter().any(|finding| finding.id == id)
            || !crate::CHECK_IDS.contains(&id)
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
        schema_version: input.schema_version,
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
