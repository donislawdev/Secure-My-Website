//! Central English resources are also consumed by the desktop frontend.
use std::{collections::BTreeMap, sync::OnceLock};

pub fn english(key: &str) -> &str {
    static TEXT: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    TEXT.get_or_init(|| {
        serde_json::from_str(include_str!("../../../resources/en.json"))
            .expect("bundled translation resources must be valid")
    })
    .get(key)
    .map(String::as_str)
    .unwrap_or(key)
}
