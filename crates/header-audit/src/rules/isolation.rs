//! Cross-origin isolation headers of the final response: the opener policy
//! (COOP), the embedder policy (COEP), the Report-Only form of each, and the
//! resource policy (CORP), read the way the HTML and Fetch standards tell
//! browsers to read them.
//!
//! COOP and COEP apply to pages, and browsers ignore them outside a secure
//! context. CORP applies to any response another page loads without CORS.
//! Only the site knows whether it needs isolation, so a missing header is
//! never a warning.

#[cfg(test)]
mod tests;

use super::{content_type::DocumentType, finding};
use crate::{Finding, ObservedSettings, Status, text::Language};
use reqwest::{Url, header::HeaderMap};
use serde::{Deserialize, Serialize};
use sfv::{BareItem, Item, Parser, Version};

/// A value one of the headers defines. Each header accepts some of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationValue {
    #[serde(rename = "unsafe-none")]
    UnsafeNone,
    #[serde(rename = "same-origin")]
    SameOrigin,
    #[serde(rename = "same-origin-allow-popups")]
    SameOriginAllowPopups,
    #[serde(rename = "noopener-allow-popups")]
    NoopenerAllowPopups,
    #[serde(rename = "require-corp")]
    RequireCorp,
    #[serde(rename = "credentialless")]
    Credentialless,
    #[serde(rename = "same-site")]
    SameSite,
    #[serde(rename = "cross-origin")]
    CrossOrigin,
}

impl IsolationValue {
    pub const fn token(self) -> &'static str {
        match self {
            Self::UnsafeNone => "unsafe-none",
            Self::SameOrigin => "same-origin",
            Self::SameOriginAllowPopups => "same-origin-allow-popups",
            Self::NoopenerAllowPopups => "noopener-allow-popups",
            Self::RequireCorp => "require-corp",
            Self::Credentialless => "credentialless",
            Self::SameSite => "same-site",
            Self::CrossOrigin => "cross-origin",
        }
    }
}

/// What a browser makes of one header of the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IsolationDeclaration {
    Missing,
    /// More than one field. Browsers join them into a value they ignore.
    Repeated,
    /// A value browsers ignore: not one this header accepts, in exactly that
    /// spelling, or not valid structured field syntax.
    Unrecognized,
    Value(IsolationValue),
}

/// The inspected headers, in the order a report lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationHeader {
    Opener,
    OpenerReportOnly,
    Embedder,
    EmbedderReportOnly,
    Resource,
}

impl IsolationHeader {
    pub const ALL: [Self; 5] = [
        Self::Opener,
        Self::OpenerReportOnly,
        Self::Embedder,
        Self::EmbedderReportOnly,
        Self::Resource,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Opener => "Cross-Origin-Opener-Policy",
            Self::OpenerReportOnly => "Cross-Origin-Opener-Policy-Report-Only",
            Self::Embedder => "Cross-Origin-Embedder-Policy",
            Self::EmbedderReportOnly => "Cross-Origin-Embedder-Policy-Report-Only",
            Self::Resource => "Cross-Origin-Resource-Policy",
        }
    }

    /// The values a browser applies. HTML defines no Report-Only form of
    /// noopener-allow-popups, so that header ignores it.
    pub const fn values(self) -> &'static [IsolationValue] {
        use IsolationValue::*;
        match self {
            Self::Opener => &[
                UnsafeNone,
                SameOriginAllowPopups,
                SameOrigin,
                NoopenerAllowPopups,
            ],
            Self::OpenerReportOnly => &[UnsafeNone, SameOriginAllowPopups, SameOrigin],
            Self::Embedder | Self::EmbedderReportOnly => &[UnsafeNone, RequireCorp, Credentialless],
            Self::Resource => &[SameOrigin, SameSite, CrossOrigin],
        }
    }

    const fn report_only(self) -> bool {
        matches!(self, Self::OpenerReportOnly | Self::EmbedderReportOnly)
    }

    /// The opener and embedder policies apply only in a secure context.
    const fn needs_secure_context(self) -> bool {
        !matches!(self, Self::Resource)
    }

    const fn missing_key(self) -> &'static str {
        match self {
            Self::Resource => "isolation.resource.missing",
            Self::Embedder | Self::EmbedderReportOnly => "isolation.embedder.missing",
            Self::Opener | Self::OpenerReportOnly => "isolation.opener.missing",
        }
    }

    /// What the value does in this header. Same-origin means one thing for a
    /// window and another for a resource.
    const fn value_key(self, value: IsolationValue) -> &'static str {
        use IsolationValue::*;
        match (self, value) {
            (Self::Embedder | Self::EmbedderReportOnly, UnsafeNone) => {
                "isolation.embedder.unsafeNone"
            }
            (_, UnsafeNone) => "isolation.opener.unsafeNone",
            (Self::Resource, SameOrigin) => "isolation.resource.sameOrigin",
            (_, SameOrigin) => "isolation.opener.sameOrigin",
            (_, SameOriginAllowPopups) => "isolation.opener.sameOriginAllowPopups",
            (_, NoopenerAllowPopups) => "isolation.opener.noopenerAllowPopups",
            (_, RequireCorp) => "isolation.embedder.requireCorp",
            (_, Credentialless) => "isolation.embedder.credentialless",
            (_, SameSite) => "isolation.resource.sameSite",
            (_, CrossOrigin) => "isolation.resource.crossOrigin",
        }
    }

    fn read(self, headers: &HeaderMap) -> IsolationDeclaration {
        use IsolationDeclaration::*;
        let mut fields = headers.get_all(self.name()).iter();
        let field = match (fields.next(), fields.next()) {
            (None, _) => return Missing,
            (Some(_), Some(_)) => return Repeated,
            // Fetch strips leading and trailing spaces and tabs from values.
            (Some(field), None) => field.as_bytes().trim_ascii(),
        };
        let accepted = |token: &[u8]| {
            self.values()
                .iter()
                .copied()
                .find(|value| value.token().as_bytes() == token)
        };
        let value = if self.needs_secure_context() {
            // HTML reads these as a structured field Item that must be a token.
            match Parser::new(field)
                .with_version(Version::Rfc8941)
                .parse::<Item>()
            {
                Ok(Item {
                    bare_item: BareItem::Token(token),
                    ..
                }) => accepted(token.as_str().as_bytes()),
                _ => None,
            }
        } else {
            // Fetch compares the whole value, case-sensitively.
            accepted(field)
        };
        value.map_or(Unrecognized, Value)
    }
}

/// The cross-origin isolation headers of the final response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsolationPolicies {
    pub opener: IsolationDeclaration,
    pub opener_report_only: IsolationDeclaration,
    pub embedder: IsolationDeclaration,
    pub embedder_report_only: IsolationDeclaration,
    pub resource: IsolationDeclaration,
    /// HTTPS, or a page on the local computer. Outside a secure context
    /// browsers ignore the opener and embedder policies.
    pub secure_context: bool,
}

impl IsolationPolicies {
    fn read(url: &Url, headers: &HeaderMap) -> Self {
        Self {
            opener: IsolationHeader::Opener.read(headers),
            opener_report_only: IsolationHeader::OpenerReportOnly.read(headers),
            embedder: IsolationHeader::Embedder.read(headers),
            embedder_report_only: IsolationHeader::EmbedderReportOnly.read(headers),
            resource: IsolationHeader::Resource.read(headers),
            secure_context: secure_context(url),
        }
    }

    pub const fn declaration(&self, header: IsolationHeader) -> IsolationDeclaration {
        match header {
            IsolationHeader::Opener => self.opener,
            IsolationHeader::OpenerReportOnly => self.opener_report_only,
            IsolationHeader::Embedder => self.embedder,
            IsolationHeader::EmbedderReportOnly => self.embedder_report_only,
            IsolationHeader::Resource => self.resource,
        }
    }

    /// A declared value with an effect that the browser does not apply here.
    /// Unsafe-none is the default, so ignoring it changes nothing.
    fn ignored_without_secure_context(&self, header: IsolationHeader) -> bool {
        !self.secure_context
            && header.needs_secure_context()
            && matches!(
                self.declaration(header),
                IsolationDeclaration::Value(value) if value != IsolationValue::UnsafeNone
            )
    }

    fn ignored(&self, header: IsolationHeader) -> bool {
        matches!(
            self.declaration(header),
            IsolationDeclaration::Repeated | IsolationDeclaration::Unrecognized
        ) || self.ignored_without_secure_context(header)
    }

    pub(crate) fn valid(&self) -> bool {
        IsolationHeader::ALL
            .into_iter()
            .all(|header| match self.declaration(header) {
                IsolationDeclaration::Value(value) => header.values().contains(&value),
                _ => true,
            })
    }

    fn assess(&self, document: DocumentType) -> (Status, &'static str) {
        use IsolationDeclaration::Value;
        use IsolationValue::*;
        match document {
            DocumentType::NoDocument => (Status::NotApplicable, "detail.isolationNoDocument"),
            DocumentType::Unknown => (Status::Review, "detail.isolationTypeUncertain"),
            DocumentType::Other if self.ignored(IsolationHeader::Resource) => {
                (Status::Review, "detail.isolationIgnored")
            }
            DocumentType::Other => match self.resource {
                Value(SameOrigin | SameSite) => (Status::Pass, "detail.isolationResource"),
                _ => (Status::Info, "detail.isolationResourceOpen"),
            },
            DocumentType::Html
                if IsolationHeader::ALL
                    .into_iter()
                    .any(|header| self.ignored(header)) =>
            {
                (Status::Review, "detail.isolationIgnored")
            }
            DocumentType::Html => match (self.opener, self.embedder) {
                (Value(SameOrigin), Value(RequireCorp | Credentialless)) => {
                    (Status::Pass, "detail.isolationIsolated")
                }
                (Value(SameOrigin | SameOriginAllowPopups | NoopenerAllowPopups), _) => {
                    (Status::Pass, "detail.isolationOpener")
                }
                _ => (Status::Info, "detail.isolationOpenerDefault"),
            },
        }
    }

    /// Each header with what it means, as lines. Report-Only headers appear
    /// only when the response sent them.
    pub fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let t = |key| language.text(key);
        IsolationHeader::ALL
            .into_iter()
            .filter_map(|header| {
                let declaration = self.declaration(header);
                if header.report_only() && declaration == IsolationDeclaration::Missing {
                    return None;
                }
                let mut lines = Vec::new();
                if header.report_only() {
                    lines.push(t("isolation.reportOnly"));
                }
                lines.push(match declaration {
                    IsolationDeclaration::Missing => t(header.missing_key()),
                    IsolationDeclaration::Repeated => t("isolation.repeated"),
                    IsolationDeclaration::Unrecognized => t("isolation.unrecognized"),
                    IsolationDeclaration::Value(value) => t(header.value_key(value)),
                });
                if self.ignored_without_secure_context(header) {
                    lines.push(t("isolation.insecure"));
                }
                Some((header.name().to_owned(), lines.join("\n")))
            })
            .collect()
    }
}

/// A potentially trustworthy URL in the sense of the Secure Contexts
/// standard, for the schemes this audit requests.
fn secure_context(url: &Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let name = host.strip_suffix('.').unwrap_or(host);
    name == "localhost"
        || name.ends_with(".localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The cross-origin isolation check, with what it read stored in the settings.
pub(super) fn evaluate(
    url: &Url,
    document: DocumentType,
    headers: &HeaderMap,
    settings: &mut ObservedSettings,
) -> Finding {
    let policies = IsolationPolicies::read(url, headers);
    let (status, detail) = policies.assess(document);
    settings.isolation = Some(policies);
    finding("isolation", status, detail)
}
