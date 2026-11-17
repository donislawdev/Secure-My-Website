//! A declared preflight lifetime, not a measurement of browser caching.
use crate::{evidence::valid_seconds, text::Language};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CorsMaxAge {
    Missing,
    Invalid,
    Repeated,
    ExceedsRange,
    /// Canonical decimal digits preserve values above JavaScript's safe integer.
    Seconds(String),
}

impl CorsMaxAge {
    pub(super) fn inspect(headers: &HeaderMap) -> Self {
        const NAME: &str = "access-control-max-age";
        if headers.get_all(NAME).iter().nth(1).is_some() {
            return Self::Repeated;
        }
        let value = match super::field(headers, NAME) {
            Ok(None) => return Self::Missing,
            Err(()) => return Self::Invalid,
            Ok(Some(value)) => value,
        };
        // Check the entire value before range handling, including any bad suffix.
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Self::Invalid;
        }
        let digits = value.trim_start_matches('0');
        if digits.is_empty() {
            return Self::Seconds("0".to_owned());
        }
        if !valid_seconds(digits) {
            return Self::ExceedsRange;
        }
        Self::Seconds(digits.to_owned())
    }

    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Seconds(value) => valid_seconds(value),
            _ => true,
        }
    }

    pub(crate) fn rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let t = |key| language.text(key);
        let value = match self {
            Self::Seconds(seconds) => t("cors.maxAgeSeconds").replace("{seconds}", seconds),
            Self::Missing => t("cors.maxAge.missing").to_owned(),
            Self::Invalid => t("cors.maxAge.invalid").to_owned(),
            Self::Repeated => t("cors.maxAge.repeated").to_owned(),
            Self::ExceedsRange => t("cors.maxAge.exceedsRange").to_owned(),
        };
        let mut rows = vec![("cors.maxAge", value)];
        if matches!(self, Self::Seconds(seconds) if seconds == "0") {
            rows.push(("cors.maxAgeMeaning", t("cors.maxAgeZeroNote").to_owned()));
        } else if matches!(self, Self::Invalid) {
            rows.push(("cors.maxAgeMeaning", t("cors.maxAgeInvalidNote").to_owned()));
        }
        rows.push(("cors.maxAgeScopeLabel", t("cors.maxAgeScope").to_owned()));
        rows
    }
}
