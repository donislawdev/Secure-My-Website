use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CorsTokenList {
    Missing,
    Invalid,
    Limited,
    Names(Vec<String>),
}

impl CorsTokenList {
    pub(super) fn inspect(headers: &HeaderMap, field: &str, case_sensitive: bool) -> Self {
        if !headers.contains_key(field) {
            return Self::Missing;
        }
        let mut names: Vec<String> = Vec::new();
        let mut bytes = 0;
        let mut limited = false;
        let parsed = super::tokens(headers, field, |token| {
            if limited
                || names.iter().any(|n| {
                    if case_sensitive {
                        n == token
                    } else {
                        n.eq_ignore_ascii_case(token)
                    }
                })
            {
                return;
            }
            if token.len() > 2048 - bytes {
                limited = true;
                return;
            }
            bytes += token.len();
            names.push(if case_sensitive {
                token.to_owned()
            } else {
                token.to_ascii_lowercase()
            });
        });
        match parsed {
            Err(super::TokenError::Invalid) => Self::Invalid,
            Err(super::TokenError::Limited) => Self::Limited,
            Ok(_) if limited => Self::Limited,
            Ok(_) => Self::Names(names),
        }
    }

    pub(crate) fn valid(&self, case_sensitive: bool) -> bool {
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
                || (!case_sensitive && name.bytes().any(|b| b.is_ascii_uppercase()))
                || !super::super::content_type::token(name).1.is_empty()
                || names[..i].contains(name)
            {
                return false;
            }
            bytes += name.len();
            true
        })
    }
}
