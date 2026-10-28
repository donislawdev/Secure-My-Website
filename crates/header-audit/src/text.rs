//! Central resources shared by reports, the CLI and the desktop frontend.
use serde::Deserialize;
use std::{collections::BTreeMap, sync::OnceLock};

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    En,
    Pl,
}

impl Language {
    pub fn text(self, key: &str) -> &str {
        static EN: OnceLock<BTreeMap<String, String>> = OnceLock::new();
        static PL: OnceLock<BTreeMap<String, String>> = OnceLock::new();
        let (cache, source) = match self {
            Self::En => (&EN, include_str!("../../../resources/en.json")),
            Self::Pl => (&PL, include_str!("../../../resources/pl.json")),
        };
        cache
            .get_or_init(|| {
                serde_json::from_str(source).expect("bundled translation resources must be valid")
            })
            .get(key)
            .map(String::as_str)
            .unwrap_or(key)
    }
}

pub fn english(key: &str) -> &str {
    Language::En.text(key)
}
