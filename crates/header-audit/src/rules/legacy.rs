//! Security headers that browsers dropped or that a newer header replaced,
//! from the deprecated list of the OWASP Secure Headers Project. Pragma, also
//! on that list, belongs to the cache check.
//!
//! X-XSS-Protection is the one with a setting worth reading. OWASP recommends
//! sending 0 or nothing, because the old filter it turns on can itself open a
//! safe page to attacks in the browsers that still had it.

#[cfg(test)]
mod tests;

use super::finding;
use crate::{Finding, ObservedSettings, Status, text::Language};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

/// The inspected headers, in the order a report lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LegacyHeader {
    #[serde(rename = "X-XSS-Protection")]
    XssProtection,
    #[serde(rename = "Public-Key-Pins")]
    PublicKeyPins,
    #[serde(rename = "Public-Key-Pins-Report-Only")]
    PublicKeyPinsReportOnly,
    #[serde(rename = "Expect-CT")]
    ExpectCt,
    #[serde(rename = "Feature-Policy")]
    FeaturePolicy,
}

impl LegacyHeader {
    pub const ALL: [Self; 5] = [
        Self::XssProtection,
        Self::PublicKeyPins,
        Self::PublicKeyPinsReportOnly,
        Self::ExpectCt,
        Self::FeaturePolicy,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::XssProtection => "X-XSS-Protection",
            Self::PublicKeyPins => "Public-Key-Pins",
            Self::PublicKeyPinsReportOnly => "Public-Key-Pins-Report-Only",
            Self::ExpectCt => "Expect-CT",
            Self::FeaturePolicy => "Feature-Policy",
        }
    }

    const fn key(self) -> &'static str {
        match self {
            Self::XssProtection => "legacy.xss.browsers",
            Self::PublicKeyPins => "legacy.publicKeyPins",
            Self::PublicKeyPinsReportOnly => "legacy.publicKeyPinsReportOnly",
            Self::ExpectCt => "legacy.expectCt",
            Self::FeaturePolicy => "legacy.featurePolicy",
        }
    }
}

/// What one X-XSS-Protection field asks browsers that still read it to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum XssMode {
    /// 0: the filter is off.
    Off,
    /// 1: the browser removes the parts of a page it suspects.
    Filter,
    /// `1; mode=block`: the browser does not show a page it suspects.
    Block,
    /// A value outside the syntax those browsers documented.
    Unreadable,
}

impl XssMode {
    const fn key(self) -> &'static str {
        match self {
            Self::Off => "legacy.xss.off",
            Self::Filter => "legacy.xss.filter",
            Self::Block => "legacy.xss.block",
            Self::Unreadable => "legacy.xss.unreadable",
        }
    }

    /// One field value, read with the syntax that MDN documents.
    fn read(value: &[u8]) -> Self {
        if !value
            .iter()
            .all(|b| *b == b'\t' || (0x20..=0x7E).contains(b))
        {
            return Self::Unreadable;
        }
        let mut parts = value.split(|b| *b == b';').map(<[u8]>::trim_ascii);
        match parts.next() {
            Some(b"0") => Self::Off,
            Some(b"1") => {
                let mut mode = Self::Filter;
                for part in parts.filter(|part| !part.is_empty()) {
                    let Some(at) = part.iter().position(|b| *b == b'=') else {
                        return Self::Unreadable;
                    };
                    let (name, argument) = (part[..at].trim_ascii(), part[at + 1..].trim_ascii());
                    if name.eq_ignore_ascii_case(b"mode") && argument.eq_ignore_ascii_case(b"block")
                    {
                        mode = Self::Block;
                    } else if !(name.eq_ignore_ascii_case(b"report") && !argument.is_empty()) {
                        return Self::Unreadable;
                    }
                }
                mode
            }
            _ => Self::Unreadable,
        }
    }
}

/// The settings of X-XSS-Protection in the final response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XssProtection {
    /// Distinct settings, in the order of the first field that asked for each.
    pub modes: Vec<XssMode>,
    /// More than one field. Browsers join them into one value.
    pub repeated: bool,
}

/// The outdated security headers of the final response. Values are not kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyHeaders {
    /// Each header once, in the order of `LegacyHeader::ALL`.
    pub headers: Vec<LegacyHeader>,
    /// Present exactly when the response sent X-XSS-Protection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xss_protection: Option<XssProtection>,
}

impl LegacyHeaders {
    fn read(headers: &HeaderMap) -> Option<Self> {
        let found: Vec<LegacyHeader> = LegacyHeader::ALL
            .into_iter()
            .filter(|header| headers.contains_key(header.name()))
            .collect();
        let xss_protection = found.contains(&LegacyHeader::XssProtection).then(|| {
            let fields = headers.get_all(LegacyHeader::XssProtection.name());
            let mut modes = Vec::new();
            for field in fields.iter() {
                let mode = XssMode::read(field.as_bytes().trim_ascii());
                if !modes.contains(&mode) {
                    modes.push(mode);
                }
            }
            XssProtection {
                modes,
                repeated: fields.iter().nth(1).is_some(),
            }
        });
        (!found.is_empty()).then_some(Self {
            headers: found,
            xss_protection,
        })
    }

    pub(crate) fn valid(&self) -> bool {
        let xss = self.headers.contains(&LegacyHeader::XssProtection);
        !self.headers.is_empty()
            && self.headers.windows(2).all(|pair| pair[0] < pair[1])
            && match &self.xss_protection {
                None => !xss,
                Some(XssProtection { modes, repeated }) => {
                    xss && !modes.is_empty()
                        && modes
                            .iter()
                            .enumerate()
                            .all(|(index, mode)| !modes[..index].contains(mode))
                        && (*repeated || modes.len() == 1)
                }
            }
    }

    /// Each header with what it means, as lines.
    pub fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let t = |key| language.text(key);
        self.headers
            .iter()
            .map(|header| {
                let mut lines = Vec::new();
                if let (LegacyHeader::XssProtection, Some(xss)) = (header, &self.xss_protection) {
                    lines.extend(xss.modes.iter().map(|mode| t(mode.key())));
                    if xss.repeated {
                        lines.push(t("legacy.xss.repeated"));
                    }
                }
                lines.push(t(header.key()));
                (header.name().to_owned(), lines.join("\n"))
            })
            .collect()
    }
}

/// The outdated headers check, with what it found stored in the settings.
pub(crate) fn evaluate(headers: &HeaderMap, settings: &mut ObservedSettings) -> Finding {
    let legacy = LegacyHeaders::read(headers);
    let (status, detail) = match &legacy {
        None => (Status::Pass, "detail.legacyNone"),
        Some(LegacyHeaders {
            xss_protection: Some(xss),
            ..
        }) if xss.modes.iter().any(|mode| *mode != XssMode::Off) => {
            (Status::Review, "detail.legacyXss")
        }
        Some(found) if found.headers == [LegacyHeader::XssProtection] => {
            (Status::Pass, "detail.legacyXssOff")
        }
        Some(_) => (Status::Info, "detail.legacyUnused"),
    };
    settings.legacy = legacy;
    finding("legacy", status, detail)
}
