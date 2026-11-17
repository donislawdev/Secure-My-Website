use super::token_list::CorsTokenList;
use crate::{evidence::SettingFact, text::Language};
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
        let mut notes = Vec::new();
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
            // Only the two tokens used by the existing interpretation are
            // projected transiently. The full lists remain the saved evidence.
            if let CorsTokenList::Names(names) = list {
                for (name, key) in [
                    ("*", "value.wildcard"),
                    ("authorization", "value.authorization"),
                ] {
                    if names.iter().any(|n| n == name) {
                        notes.push(SettingFact::new(label, key));
                    }
                }
            }
        }
        let explanations = super::request_notes::rows(&notes, language);
        if explanations.is_empty() {
            rows.push((
                "cors.requestScope",
                language.text("cors.requestScopeNote").to_owned(),
            ));
        } else {
            rows.extend(explanations);
        }
        rows
    }
}
