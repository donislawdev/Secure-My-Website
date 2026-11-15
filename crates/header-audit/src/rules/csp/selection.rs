//! Source-list lookup and keyword explanations, not browser permissions.
use super::inventory::Policy;
use crate::text::Language;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Context {
    label_key: String,
    chain: Vec<String>,
    inline_label_key: Option<String>,
    strict_dynamic_note_key: Option<String>,
    #[serde(default)]
    inline_attribute: bool,
    #[serde(default)]
    compilation: bool,
    url_assessment: Option<UrlAssessment>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UrlAssessment {
    label_key: String,
    missing_key: String,
}

fn contexts() -> &'static [Context] {
    static CONTEXTS: OnceLock<Vec<Context>> = OnceLock::new();
    CONTEXTS.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../../../resources/csp-source-contexts.json"
        ))
        .expect("bundled CSP source contexts must be valid")
    })
}

pub(super) struct SourceNotes {
    pub(super) directives: BTreeMap<&'static str, String>,
    pub(super) absent: Option<String>,
    pub(super) assessments: Vec<(&'static str, String)>,
}

#[derive(Default)]
struct AttributeHashNotes<'a> {
    labels: Vec<&'a str>,
    no_hash: bool,
    broad_labels: Vec<&'a str>,
}

pub(super) fn source_notes(policy: &Policy, language: Language) -> SourceNotes {
    let mut groups: Vec<(Option<&str>, bool, Vec<&str>)> = Vec::new();
    let mut inline_groups: BTreeMap<&str, (Vec<&str>, bool)> = BTreeMap::new();
    let mut strict_dynamic_groups: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut hash_groups: BTreeMap<&str, AttributeHashNotes<'_>> = BTreeMap::new();
    let mut compilation_source = None;
    let mut assessments = Vec::new();
    for context in contexts() {
        // Presence, not the source-list contents, stops fallback resolution.
        let selected = context
            .chain
            .iter()
            .position(|name| policy.directives.contains_key(name));
        let name = selected.map(|i| context.chain[i].as_str());
        let fallback = selected.is_some_and(|i| i > 0);
        if let Some(assessment) = &context.url_assessment {
            let value = name.map_or_else(
                || language.text(&assessment.missing_key).to_owned(),
                |name| {
                    language
                        .text("csp.urlSelected")
                        .replace(
                            "{assessment}",
                            language.text(url_assessment_key(&policy.directives[name])),
                        )
                        .replace("{name}", name)
                },
            );
            assessments.push((assessment.label_key.as_str(), value));
        }
        if context.compilation {
            compilation_source = name;
        }
        if let Some(name) = name.filter(|_| context.inline_attribute) {
            let values = &policy.directives[name];
            if values.iter().any(|key| key == "value.cspUnsafeHashes") {
                let has_hash = values.iter().any(|key| key == "value.cspHash");
                let group = hash_groups.entry(name).or_default();
                group.labels.push(&context.label_key);
                group.no_hash = !has_hash;
                // A style attribute does not inherit script strict-dynamic rules.
                let inline_overridden = has_hash
                    || values.iter().any(|key| key == "value.cspNonce")
                    || (context.strict_dynamic_note_key.is_some()
                        && values.iter().any(|key| key == "value.cspStrictDynamic"));
                if values.iter().any(|key| key == "value.cspInline") && !inline_overridden {
                    group.broad_labels.push(&context.label_key);
                }
            }
        }
        if let (Some(name), Some(key)) = (name, &context.strict_dynamic_note_key) {
            let values = &policy.directives[name];
            // This keyword has effects even when no nonce or hash was recognized.
            if values.iter().any(|value| value == "value.cspStrictDynamic") {
                let keys = strict_dynamic_groups.entry(name).or_default();
                keys.push(key);
                if !context.inline_attribute {
                    keys.push("csp.strictDynamicTrust");
                    if !values
                        .iter()
                        .any(|value| matches!(value.as_str(), "value.cspNonce" | "value.cspHash"))
                    {
                        keys.push("csp.strictDynamicNoSeed");
                    }
                }
            }
        }
        if let (Some(name), Some(label)) = (name, &context.inline_label_key) {
            let values = &policy.directives[name];
            // Grammar categories establish this override, not content matches or strength.
            if values.iter().any(|key| key == "value.cspInline")
                && values
                    .iter()
                    .any(|key| matches!(key.as_str(), "value.cspNonce" | "value.cspHash"))
            {
                let group = inline_groups.entry(name).or_default();
                group.0.push(label);
                group.1 |= context.inline_attribute;
            }
        }
        if let Some(group) = groups
            .iter_mut()
            .find(|(n, f, _)| *n == name && *f == fallback)
        {
            group.2.push(&context.label_key);
        } else {
            groups.push((name, fallback, vec![&context.label_key]));
        }
    }
    let mut notes = SourceNotes {
        directives: BTreeMap::new(),
        absent: None,
        assessments,
    };
    for (name, fallback, labels) in groups {
        let contexts = labels
            .iter()
            .map(|k| language.text(k))
            .collect::<Vec<_>>()
            .join(", ");
        if let Some(name) = name {
            let note = language
                .text(if fallback {
                    "csp.sourceFallback"
                } else {
                    "csp.sourceDirect"
                })
                .replace("{contexts}", &contexts);
            let text = notes.directives.entry(name).or_default();
            text.push('\n');
            text.push_str(&note);
        } else {
            notes.absent = Some(contexts);
        }
    }
    for (name, (labels, attributes)) in inline_groups {
        let contexts = labels
            .iter()
            .map(|k| language.text(k))
            .collect::<Vec<_>>()
            .join(", ");
        let text = notes.directives.entry(name).or_default();
        text.push('\n');
        text.push_str(
            &language
                .text("csp.inlineOverride")
                .replace("{contexts}", &contexts),
        );
        if attributes {
            text.push('\n');
            text.push_str(language.text("csp.inlineAttributes"));
        }
    }
    for (name, keys) in strict_dynamic_groups {
        let text = notes.directives.entry(name).or_default();
        for key in keys {
            text.push('\n');
            text.push_str(language.text(key));
        }
    }
    for (
        name,
        AttributeHashNotes {
            labels,
            no_hash,
            broad_labels,
        },
    ) in hash_groups
    {
        let text = notes.directives.entry(name).or_default();
        for (key, labels, show) in [
            ("csp.unsafeHashesAttributes", &labels, true),
            ("csp.unsafeHashesNoHash", &labels, no_hash),
            (
                "csp.unsafeHashesBroadInline",
                &broad_labels,
                !broad_labels.is_empty(),
            ),
        ] {
            if show {
                let contexts = labels
                    .iter()
                    .map(|k| language.text(k))
                    .collect::<Vec<_>>()
                    .join(", ");
                text.push('\n');
                text.push_str(&language.text(key).replace("{contexts}", &contexts));
            }
        }
    }
    for name in super::DIRECTIVES {
        let Some(values) = policy.directives.get(name) else {
            continue;
        };
        let broad = values.iter().any(|key| key == "value.cspEval");
        let wasm = values.iter().any(|key| key == "value.cspWasmEval");
        if !broad && !wasm {
            continue;
        }
        let text = notes.directives.entry(name).or_default();
        let mut append = |key| {
            text.push('\n');
            text.push_str(language.text(key));
        };
        if Some(name) != compilation_source {
            append("csp.evalNotSelected");
        } else {
            append(if broad {
                "csp.evalBroad"
            } else {
                "csp.evalWasm"
            });
            if broad && wasm {
                append("csp.evalWasmRedundant");
            }
            append("csp.evalScope");
        }
    }
    notes
}

// Classify recorded URL declarations conservatively, without matching a target URL.
fn url_assessment_key(values: &[String]) -> &'static str {
    if values.len() == 1 && matches!(values[0].as_str(), "value.emptyList" | "value.cspNone") {
        return "csp.urlNoMatch";
    }
    if values.iter().any(|key| key == "value.otherExpressions") {
        return "csp.urlUnassessed";
    }
    if values.iter().any(|key| {
        matches!(
            key.as_str(),
            "value.wildcard" | "value.httpScheme" | "value.httpsScheme" | "value.dataScheme"
        )
    }) {
        return "csp.urlBroad";
    }
    if values.iter().any(|key| key == "value.cspHosts") {
        return "csp.urlListed";
    }
    if values.iter().any(|key| key == "value.cspSelf")
        && values
            .iter()
            .all(|key| matches!(key.as_str(), "value.cspSelf" | "value.cspNone"))
    {
        return "csp.urlSelf";
    }
    "csp.urlUnassessed"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn csp_source_catalog_has_complete_translations_and_inspected_directives() {
        let mut labels = BTreeSet::new();
        let mut primaries = BTreeSet::new();
        assert_eq!(contexts().len(), 15);
        assert_eq!(
            contexts()
                .iter()
                .filter(|c| c.url_assessment.is_some())
                .count(),
            3
        );
        assert_eq!(contexts().iter().filter(|c| c.compilation).count(), 1);
        assert_eq!(
            contexts()
                .iter()
                .filter(|c| c.inline_label_key.is_some())
                .count(),
            4
        );
        assert_eq!(contexts().iter().filter(|c| c.inline_attribute).count(), 2);
        assert_eq!(
            contexts()
                .iter()
                .filter(|c| c.strict_dynamic_note_key.is_some())
                .count(),
            2
        );
        for context in contexts() {
            if context.compilation {
                assert_eq!(context.chain, ["script-src", "default-src"]);
                assert!(context.inline_label_key.is_none());
                assert!(context.strict_dynamic_note_key.is_none());
            }
            assert!(labels.insert(&context.label_key));
            assert!(primaries.insert(&context.chain[0]));
            if matches!(context.chain[0].as_str(), "base-uri" | "form-action") {
                assert_eq!(context.chain.len(), 1);
            } else {
                assert!((2..=4).contains(&context.chain.len()));
                assert_eq!(context.chain.last().unwrap(), "default-src");
            }
            assert_eq!(
                context.chain.iter().collect::<BTreeSet<_>>().len(),
                context.chain.len()
            );
            for name in &context.chain {
                assert!(super::super::DIRECTIVES.contains(&name.as_str()));
            }
            for language in [Language::En, Language::Pl] {
                if let Some(assessment) = &context.url_assessment {
                    assert_ne!(language.text(&assessment.label_key), assessment.label_key);
                    assert_ne!(
                        language.text(&assessment.missing_key),
                        assessment.missing_key
                    );
                    assert!(matches!(
                        context.chain[0].as_str(),
                        "object-src" | "base-uri" | "form-action"
                    ));
                }
                assert_ne!(language.text(&context.label_key), context.label_key);
                if let Some(key) = &context.inline_label_key {
                    assert_ne!(language.text(key), key);
                }
                if let Some(key) = &context.strict_dynamic_note_key {
                    assert_ne!(language.text(key), key);
                    assert!(matches!(
                        context.chain[0].as_str(),
                        "script-src-elem" | "script-src-attr"
                    ));
                }
            }
            assert!(!context.inline_attribute || context.inline_label_key.is_some());
        }
    }
}
