//! Source-list lookup only, not permission or inline-code evaluation.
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
}

pub(super) fn source_notes(policy: &Policy, language: Language) -> SourceNotes {
    let mut groups: Vec<(Option<&str>, bool, Vec<&str>)> = Vec::new();
    for context in contexts() {
        // Presence, not the source-list contents, stops fallback resolution.
        let selected = context
            .chain
            .iter()
            .position(|name| policy.directives.contains_key(name));
        let name = selected.map(|i| context.chain[i].as_str());
        let fallback = selected.is_some_and(|i| i > 0);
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
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn csp_source_catalog_has_complete_translations_and_inspected_directives() {
        let mut labels = BTreeSet::new();
        let mut primaries = BTreeSet::new();
        assert_eq!(contexts().len(), 12);
        for context in contexts() {
            assert!(labels.insert(&context.label_key));
            assert!(primaries.insert(&context.chain[0]));
            assert!((2..=4).contains(&context.chain.len()));
            assert_eq!(context.chain.last().unwrap(), "default-src");
            assert_eq!(
                context.chain.iter().collect::<BTreeSet<_>>().len(),
                context.chain.len()
            );
            for name in &context.chain {
                assert!(super::super::DIRECTIVES.contains(&name.as_str()));
            }
            for language in [Language::En, Language::Pl] {
                assert_ne!(language.text(&context.label_key), context.label_key);
            }
        }
    }
}
