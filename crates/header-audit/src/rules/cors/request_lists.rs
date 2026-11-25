use super::token_list::CorsTokenList;
use crate::text::Language;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorsRequestLists {
    pub methods: CorsTokenList,
    pub headers: CorsTokenList,
}

impl CorsRequestLists {
    pub(super) fn inspect(headers: &HeaderMap) -> Self {
        Self {
            methods: CorsTokenList::inspect(headers, "access-control-allow-methods", true),
            headers: CorsTokenList::inspect(headers, "access-control-allow-headers", false),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        self.methods.valid(true) && self.headers.valid(false)
    }

    pub(crate) fn rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let mut rows = Vec::new();
        for (label, list) in [
            ("fact.cors.methods", &self.methods),
            ("fact.cors.headers", &self.headers),
        ] {
            let value = match list {
                CorsTokenList::Names(names) if !names.is_empty() => names.join(", "),
                _ => language
                    .text(match list {
                        CorsTokenList::Missing => "cors.listMissing",
                        CorsTokenList::Invalid => "cors.listInvalid",
                        CorsTokenList::Limited => "cors.listLimited",
                        CorsTokenList::Names(_) => "cors.listEmpty",
                    })
                    .to_owned(),
            };
            rows.push((label, value));
        }
        rows.extend(self.notes(language));
        rows.push((
            "cors.requestScope",
            language.text("cors.requestScopeNote").to_owned(),
        ));
        rows
    }

    /// Explains wildcards, which Fetch ignores for requests with credentials.
    /// A wildcard never covers Authorization, so the note says whether it is listed.
    pub(crate) fn notes(&self, language: Language) -> Vec<(&'static str, String)> {
        let lists = |list: &CorsTokenList, name: &str| matches!(list, CorsTokenList::Names(names) if names.iter().any(|n| n == name));
        let t = |key| language.text(key).to_owned();
        let mut rows = Vec::new();
        if lists(&self.methods, "*") {
            rows.push((
                "cors.requestMethodsWildcard",
                t("cors.requestMethodsWildcardNote"),
            ));
        }
        if lists(&self.headers, "*") {
            rows.push((
                "cors.requestHeadersWildcard",
                t("cors.requestHeadersWildcardNote"),
            ));
            rows.push((
                "cors.requestAuthorization",
                t(if lists(&self.headers, "authorization") {
                    "cors.requestAuthorizationListed"
                } else {
                    "cors.requestAuthorizationRequired"
                }),
            ));
        }
        rows
    }
}
