//! Interpret sandbox declarations independently from URL source lists.
use serde::Deserialize;
use std::sync::OnceLock;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Token {
    token: String,
    key: String,
    note_key: String,
}

fn tokens() -> &'static [Token] {
    static TOKENS: OnceLock<Vec<Token>> = OnceLock::new();
    TOKENS.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../../../resources/csp-sandbox-tokens.json"
        ))
        .expect("bundled sandbox tokens must be valid")
    })
}

pub(super) fn categories(source: &str) -> Vec<String> {
    let tokens = tokens();
    let mut present = vec![false; tokens.len()];
    let mut unknown = false;
    for token in source.split_ascii_whitespace() {
        if let Some(index) = tokens
            .iter()
            .position(|t| t.token.eq_ignore_ascii_case(token))
        {
            present[index] = true;
        } else {
            unknown = true;
        }
    }
    let mut values: Vec<_> = tokens
        .iter()
        .zip(present)
        .filter(|(_, seen)| *seen)
        .map(|(t, _)| t.key.clone())
        .collect();
    if unknown {
        values.push("value.sandboxUnrecognized".into());
    }
    if values.is_empty() {
        values.push("value.sandboxAllRestrictions".into());
    }
    values
}

pub(super) fn valid(values: &[String]) -> bool {
    !values.is_empty()
        && values.len() <= tokens().len() + 1
        && values.iter().enumerate().all(|(i, key)| {
            !values[..i].contains(key)
                && (tokens().iter().any(|t| &t.key == key)
                    || key == "value.sandboxUnrecognized"
                    || (key == "value.sandboxAllRestrictions" && values.len() == 1))
        })
}

pub(super) fn notes(values: &[String], report_only: bool) -> (Vec<&str>, Vec<&str>) {
    let has = |key| values.iter().any(|v| v == key);
    if report_only {
        return (vec!["csp.sandboxIgnored"], vec!["csp.sandboxScope"]);
    }
    let mut explanations = vec!["csp.sandboxScope"];
    explanations.extend(
        tokens()
            .iter()
            .filter(|t| has(t.key.as_str()))
            .map(|t| t.note_key.as_str()),
    );
    if has("value.sandboxTop") && has("value.sandboxTopActivation") {
        explanations.push("csp.sandboxNavigationRedundant");
    }
    if has("value.sandboxScripts") && has("value.sandboxSameOrigin") {
        explanations.push("csp.sandboxScriptsOrigin");
    }
    if has("value.sandboxUnrecognized") {
        return (vec!["csp.sandboxUnknown"], explanations);
    }
    let mut uses = Vec::new();
    for (key, allowed, restricted) in [
        (
            "value.sandboxScripts",
            "csp.sandboxScriptsException",
            "csp.sandboxScriptsRestricted",
        ),
        (
            "value.sandboxForms",
            "csp.sandboxFormsException",
            "csp.sandboxFormsRestricted",
        ),
        (
            "value.sandboxSameOrigin",
            "csp.sandboxOriginException",
            "csp.sandboxOriginRestricted",
        ),
        (
            "value.sandboxPopups",
            "csp.sandboxPopupsException",
            "csp.sandboxPopupsRestricted",
        ),
        (
            "value.sandboxDownloads",
            "csp.sandboxDownloadsException",
            "csp.sandboxDownloadsRestricted",
        ),
    ] {
        uses.push(if has(key) { allowed } else { restricted });
    }
    uses.push(if has("value.sandboxTop") {
        "csp.sandboxNavigation.exception"
    } else if has("value.sandboxTopActivation") {
        "csp.sandboxNavigation.activation"
    } else {
        "csp.sandboxNavigation.restricted"
    });
    (uses, explanations)
}
