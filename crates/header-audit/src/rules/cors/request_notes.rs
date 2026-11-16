use crate::{evidence::SettingFact, text::Language};

pub(crate) fn rows(facts: &[SettingFact], language: Language) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();
    for (label, note_label, note) in [
        (
            "fact.cors.methods",
            "cors.requestMethodsWildcard",
            "cors.requestMethodsWildcardNote",
        ),
        (
            "fact.cors.headers",
            "cors.requestHeadersWildcard",
            "cors.requestHeadersWildcardNote",
        ),
    ] {
        let has = |value| {
            facts
                .iter()
                .any(|f| f.label_key == label && f.value_key == value)
        };
        // Saved observations can contain contradictory states. Never interpret
        // a wildcard from a list also marked missing, empty or unassessed.
        if !has("value.wildcard")
            || ["value.unassessed", "value.undeclared", "value.emptyList"]
                .into_iter()
                .any(has)
        {
            continue;
        }
        rows.push((note_label, language.text(note).to_owned()));
        if label == "fact.cors.headers" {
            rows.push((
                "cors.requestAuthorization",
                language
                    .text(if has("value.authorization") {
                        "cors.requestAuthorizationListed"
                    } else {
                        "cors.requestAuthorizationRequired"
                    })
                    .to_owned(),
            ));
        }
    }
    if !rows.is_empty() {
        rows.push((
            "cors.requestScope",
            language.text("cors.requestScopeNote").to_owned(),
        ));
    }
    rows
}
