use header_audit::{CspInventory, CspPolicy, ObservedSettings, PolicyList, text::Language};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

// Independent expected contexts, in the fixture's documented order.
const CONTEXTS: &[(&str, &str)] = &[
    ("scripts", "script-src-elem"),
    ("handlers", "script-src-attr"),
    ("styles", "style-src-elem"),
    ("styleAttributes", "style-src-attr"),
    ("images", "img-src"),
    ("connections", "connect-src"),
    ("fonts", "font-src"),
    ("media", "media-src"),
    ("objects", "object-src"),
    ("manifests", "manifest-src"),
    ("frames", "frame-src"),
    ("workers", "worker-src"),
    ("compilation", "script-src"),
    ("base", "base-uri"),
    ("forms", "form-action"),
];

#[derive(Deserialize)]
struct Case {
    name: String,
    directives: BTreeMap<String, Vec<String>>,
    expected: Vec<Option<String>>,
}

/// Whether a line of `value` names the context, after the note's own words if it has any.
fn names_context(value: &str, note_prefix: Option<&str>, context: &str) -> bool {
    value.lines().any(|line| {
        let contexts = match note_prefix {
            Some(prefix) => line.strip_prefix(prefix),
            None => Some(line),
        };
        contexts.is_some_and(|names| names.split(", ").any(|name| name == context))
    })
}

#[test]
fn csp_source_selection_preserves_fallback_precedence_and_policy_boundaries() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../fixtures/csp-source-selection.json")).unwrap();
    let policies: Vec<_> = cases
        .iter()
        .map(|case| CspPolicy {
            directives: case.directives.clone(),
            other_directives: false,
            host_sources: Default::default(),
            duplicate_directives: Default::default(),
            trusted_types_policy_names: None,
        })
        .collect();
    let inventory = CspInventory {
        enforced: Some(PolicyList::Policies(policies.clone())),
        report_only: Some(PolicyList::Policies(policies.into_iter().rev().collect())),
    };
    let reopened = serde_json::from_slice(&serde_json::to_vec(&inventory).unwrap()).unwrap();
    let settings = ObservedSettings {
        csp: Some(reopened),
        ..Default::default()
    };
    for language in [Language::En, Language::Pl] {
        let rows = settings.display_rows("csp", language);
        assert_eq!(
            rows.iter()
                .map(|(label, _)| label)
                .collect::<BTreeSet<_>>()
                .len(),
            rows.len()
        );
        for (mode, reverse) in [("value.enforcement", false), ("value.reportOnly", true)] {
            for (i, case) in cases.iter().enumerate() {
                assert_eq!(case.expected.len(), CONTEXTS.len());
                let number = if reverse { cases.len() - i } else { i + 1 };
                let prefix = language
                    .text("csp.policy")
                    .replace("{mode}", language.text(mode))
                    .replace("{number}", &number.to_string());
                for ((context, primary), expected) in CONTEXTS.iter().zip(&case.expected) {
                    let context = language.text(&format!("csp.context.{context}")).to_owned();
                    let label = match expected {
                        Some(name) => format!("{prefix} · {name}"),
                        None => language
                            .text("csp.sourceAbsent")
                            .replace("{policy}", &prefix),
                    };
                    let note_prefix = expected.as_ref().map(|name| {
                        language
                            .text(if name == primary {
                                "csp.sourceDirect"
                            } else {
                                "csp.sourceFallback"
                            })
                            .replace("{contexts}", "")
                    });
                    let matches: Vec<_> = rows
                        .iter()
                        .filter(|(actual, value)| {
                            actual == &label
                                && names_context(value, note_prefix.as_deref(), &context)
                        })
                        .collect();
                    assert_eq!(matches.len(), 1, "{}: {context}", case.name);
                }
            }
        }
        assert!(rows.iter().any(
            |(label, value)| label == language.text("csp.sourceScopeLabel")
                && value == language.text("csp.sourceScope")
        ));
    }
}

#[test]
fn csp_source_selection_does_not_invent_coverage_for_unreadable_or_missing_inventory() {
    for list in [
        PolicyList::Limit,
        PolicyList::Unsupported,
        PolicyList::Policies(vec![]),
    ] {
        let settings = ObservedSettings {
            csp: Some(CspInventory {
                enforced: Some(list),
                report_only: None,
            }),
            ..Default::default()
        };
        let rows = settings.display_rows("csp", Language::En);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].1.contains("No source directive"));
    }
    assert!(
        ObservedSettings::default()
            .display_rows("csp", Language::En)
            .is_empty()
    );
}
