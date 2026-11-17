//! Declared response-header names, not a browser CORS access result.
pub use super::token_list::CorsTokenList as CorsExposure;
use crate::text::Language;

impl CorsExposure {
    pub(crate) fn exposure_rows(&self, language: Language) -> Vec<(&'static str, String)> {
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
