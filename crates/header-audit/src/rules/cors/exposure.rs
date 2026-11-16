//! Declared response-header names, not a browser CORS access result.
use crate::text::Language;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CorsExposure {
    Missing,
    Invalid,
    Limited,
    Names(Vec<String>),
}

impl CorsExposure {
    pub(super) fn inspect(headers: &HeaderMap) -> Self {
        if !headers.contains_key("access-control-expose-headers") {
            return Self::Missing;
        }
        let mut names: Vec<String> = Vec::new();
        let mut bytes = 0;
        let mut limited = false;
        let parsed = super::tokens(headers, "access-control-expose-headers", |token| {
            if limited || names.iter().any(|n| n.eq_ignore_ascii_case(token)) {
                return;
            }
            if token.len() > 2048 - bytes {
                limited = true;
                return;
            }
            bytes += token.len();
            names.push(token.to_ascii_lowercase());
        });
        match parsed {
            Err(super::TokenError::Invalid) => Self::Invalid,
            Err(super::TokenError::Limited) => Self::Limited,
            Ok(_) if limited => Self::Limited,
            Ok(_) => Self::Names(names),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        let Self::Names(names) = self else {
            return true;
        };
        if names.len() > 64 {
            return false;
        }
        let mut bytes = 0;
        names.iter().enumerate().all(|(i, name)| {
            if name.is_empty()
                || name.len() > 2048 - bytes
                || name.bytes().any(|b| b.is_ascii_uppercase())
                || !super::super::content_type::token(name).1.is_empty()
                || names[..i].contains(name)
            {
                return false;
            }
            bytes += name.len();
            true
        })
    }

    pub(crate) fn rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let t = |key| language.text(key).to_owned();
        let mut rows = vec![(
            "cors.exposeHeader",
            t(match self {
                Self::Missing => "cors.expose.missing",
                Self::Invalid => "cors.expose.invalid",
                Self::Limited => "cors.expose.limited",
                Self::Names(_) => "cors.expose.parsed",
            }),
        )];
        if let Self::Names(names) = self {
            rows.push((
                "cors.exposeNames",
                if names.is_empty() {
                    t("cors.exposeEmpty")
                } else {
                    names.join(", ")
                },
            ));
            if names.iter().any(|n| n == "*") {
                rows.push(("cors.exposeWildcard", t("cors.exposeWildcardNote")));
            }
            if names
                .iter()
                .any(|n| matches!(n.as_str(), "*" | "set-cookie" | "set-cookie2"))
            {
                rows.push(("cors.exposeForbidden", t("cors.exposeForbiddenNote")));
            }
        }
        rows.push(("cors.exposeMeaning", t("cors.exposeScope")));
        rows
    }
}
