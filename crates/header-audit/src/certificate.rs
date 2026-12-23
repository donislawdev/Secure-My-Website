use crate::{ObservedSettings, evidence::SettingFact, rules::date, tls::IncompleteChains};
use reqwest::tls::{TlsInfo, Version};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use x509_parser::prelude::*;

const MAX_SAN_NAMES: usize = 32;

fn dns_name(value: &str) -> bool {
    value.len() <= 253
        && value
            .strip_prefix("*.")
            .unwrap_or(value)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateSummary {
    /// Start of validity (not before), in the same form as `expires_utc`.
    pub issued_utc: String,
    pub expires_utc: String,
    /// A common name can identify a private CA.
    pub issuer_common_name: Option<String>,
    /// The organization that signed it, by which the CAA check knows the authority.
    pub issuer_organization: Option<String>,
    /// The server did not send the certificate that signed this one.
    pub chain_incomplete: bool,
    /// None means the extension could not be interpreted.
    pub san_counts: Option<SanCounts>,
    pub san_names: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SanCounts {
    pub dns: usize,
    pub ip: usize,
}

impl CertificateSummary {
    pub(crate) fn valid_for_display(&self) -> bool {
        date::parse_utc(&self.issued_utc).is_some()
            && date::parse_utc(&self.expires_utc).is_some()
            && self.san_names.len() <= MAX_SAN_NAMES
            && self
                .san_names
                .iter()
                .all(|s| dns_name(s) || s.parse::<IpAddr>().is_ok())
            && [&self.issuer_common_name, &self.issuer_organization]
                .into_iter()
                .flatten()
                .all(|name| is_shown(name))
            && self
                .san_counts
                .as_ref()
                .is_none_or(|s| s.dns <= 65_536 && s.ip <= 65_536)
    }
}

/// A name a report may show.
fn is_shown(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 128
        && name.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}

/// The one name of its kind in an issuer, when a report may show it.
fn only<'a>(mut names: impl Iterator<Item = &'a AttributeTypeAndValue<'a>>) -> Option<String> {
    let name = names.next()?.as_str().ok()?;
    (names.next().is_none() && is_shown(name)).then(|| name.to_owned())
}

pub(crate) fn observe(
    info: Option<&TlsInfo>,
    chains: &IncompleteChains,
    settings: &mut ObservedSettings,
) {
    let version = match info.and_then(TlsInfo::version) {
        Some(Version::TLS_1_0) => "value.tls10",
        Some(Version::TLS_1_1) => "value.tls11",
        Some(Version::TLS_1_2) => "value.tls12",
        Some(Version::TLS_1_3) => "value.tls13",
        _ => "value.tlsUnknown",
    };
    settings
        .facts
        .push(SettingFact::new("fact.https.tls", version));
    settings.certificate = info.and_then(TlsInfo::peer_certificate).and_then(|leaf| {
        let mut summary = summarize(leaf)?;
        summary.chain_incomplete = chains.hold(leaf);
        Some(summary)
    });
}

pub(crate) fn parse_leaf(der: &[u8]) -> Option<X509Certificate<'_>> {
    if der.len() > 65_536 {
        return None;
    }
    let ([], certificate) = X509Certificate::from_der(der).ok()? else {
        return None;
    };
    Some(certificate)
}

/// The report form of a certificate time, `YYYY-MM-DDTHH:MM:SSZ`.
fn utc(time: &ASN1Time) -> Option<String> {
    let moment = ASN1Time::from_timestamp(time.timestamp())
        .ok()?
        .to_datetime();
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        moment.year(),
        u8::from(moment.month()),
        moment.day(),
        moment.hour(),
        moment.minute(),
        moment.second()
    ))
}

pub(crate) fn summarize(der: &[u8]) -> Option<CertificateSummary> {
    let certificate = parse_leaf(der)?;
    let issued_utc = utc(&certificate.validity().not_before)?;
    let expires_utc = utc(&certificate.validity().not_after)?;
    let issuer = certificate.issuer();
    let issuer_common_name = only(issuer.iter_common_name());
    let issuer_organization = only(issuer.iter_organization());
    let mut san_names = Vec::new();
    let san_counts = certificate
        .subject_alternative_name()
        .ok()
        .map(|extension| {
            let mut counts = SanCounts::default();
            if let Some(extension) = extension {
                for name in &extension.value.general_names {
                    match name {
                        GeneralName::DNSName(name) => {
                            counts.dns += 1;
                            if san_names.len() < MAX_SAN_NAMES && dns_name(name) {
                                san_names.push((*name).to_owned());
                            }
                        }
                        GeneralName::IPAddress(bytes) => {
                            counts.ip += 1;
                            if san_names.len() < MAX_SAN_NAMES {
                                if let Ok(octets) = <[u8; 4]>::try_from(*bytes) {
                                    san_names.push(Ipv4Addr::from(octets).to_string());
                                } else if let Ok(octets) = <[u8; 16]>::try_from(*bytes) {
                                    san_names.push(Ipv6Addr::from(octets).to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            counts
        });
    Some(CertificateSummary {
        issued_utc,
        expires_utc,
        issuer_common_name,
        issuer_organization,
        chain_incomplete: false,
        san_counts,
        san_names,
    })
}
