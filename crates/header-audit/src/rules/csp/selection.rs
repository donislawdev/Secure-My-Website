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

/// Label keys of the uses one source list answers for, in catalog order.
type Labels<'a> = Vec<&'a str>;

#[derive(Default)]
struct AttributeHashNotes<'a> {
    labels: Labels<'a>,
    no_hash: bool,
    broad_labels: Labels<'a>,
}

/// The catalog's uses, gathered under the directive whose source list answers for each.
#[derive(Default)]
struct Selection<'a> {
    /// Directive (none when no list applies), whether it is a fallback, and the uses.
    groups: Vec<(Option<&'a str>, bool, Labels<'a>)>,
    /// Uses where a nonce or hash overrides 'unsafe-inline', and whether one is an attribute.
    inline: BTreeMap<&'a str, (Labels<'a>, bool)>,
    strict_dynamic: BTreeMap<&'a str, Vec<&'a str>>,
    attribute_hashes: BTreeMap<&'a str, AttributeHashNotes<'a>>,
    /// The directive that decides whether scripts may compile code from strings.
    compilation: Option<&'a str>,
}

fn has(values: &[String], key: &str) -> bool {
    values.iter().any(|value| value == key)
}

fn has_nonce_or_hash(values: &[String]) -> bool {
    has(values, "value.cspNonce") || has(values, "value.cspHash")
}

impl<'a> Selection<'a> {
    fn add(&mut self, context: &'a Context, name: Option<&'a str>, fallback: bool) {
        match self
            .groups
            .iter_mut()
            .find(|(n, f, _)| *n == name && *f == fallback)
        {
            Some(group) => group.2.push(&context.label_key),
            None => self.groups.push((name, fallback, vec![&context.label_key])),
        }
        if context.compilation {
            self.compilation = name;
        }
    }

    /// What the keywords of the selected list mean for this use.
    fn add_keywords(&mut self, context: &'a Context, name: &'a str, values: &[String]) {
        if context.inline_attribute && has(values, "value.cspUnsafeHashes") {
            self.add_attribute_hashes(context, name, values);
        }
        // This keyword has effects even when no nonce or hash was recognized.
        if let Some(key) = &context.strict_dynamic_note_key
            && has(values, "value.cspStrictDynamic")
        {
            let keys = self.strict_dynamic.entry(name).or_default();
            keys.push(key);
            if !context.inline_attribute {
                keys.push("csp.strictDynamicTrust");
                if !has_nonce_or_hash(values) {
                    keys.push("csp.strictDynamicNoSeed");
                }
            }
        }
        // Grammar categories establish this override, not content matches or strength.
        if let Some(label) = &context.inline_label_key
            && has(values, "value.cspInline")
            && has_nonce_or_hash(values)
        {
            let (labels, attributes) = self.inline.entry(name).or_default();
            labels.push(label);
            *attributes |= context.inline_attribute;
        }
    }

    fn add_attribute_hashes(&mut self, context: &'a Context, name: &'a str, values: &[String]) {
        let group = self.attribute_hashes.entry(name).or_default();
        group.labels.push(&context.label_key);
        group.no_hash = !has(values, "value.cspHash");
        // A style attribute does not inherit script strict-dynamic rules.
        let inline_overridden = has_nonce_or_hash(values)
            || (context.strict_dynamic_note_key.is_some() && has(values, "value.cspStrictDynamic"));
        if has(values, "value.cspInline") && !inline_overridden {
            group.broad_labels.push(&context.label_key);
        }
    }
}

/// The notes of one policy, each on its own line under its directive.
struct NoteWriter {
    language: Language,
    directives: BTreeMap<&'static str, String>,
}

impl NoteWriter {
    fn push(&mut self, name: &'static str, note: &str) {
        let text = self.directives.entry(name).or_default();
        text.push('\n');
        text.push_str(note);
    }

    fn push_key(&mut self, name: &'static str, key: &str) {
        self.push(name, self.language.text(key));
    }

    fn push_with_contexts(&mut self, name: &'static str, key: &str, labels: &[&str]) {
        let contexts = self.contexts(labels);
        let note = self.language.text(key).replace("{contexts}", &contexts);
        self.push(name, &note);
    }

    fn contexts(&self, labels: &[&str]) -> String {
        let labels: Vec<_> = labels.iter().map(|key| self.language.text(key)).collect();
        labels.join(", ")
    }

    /// What 'unsafe-eval' and 'wasm-unsafe-eval' do in each directive that has them.
    fn push_compilation(&mut self, policy: &Policy, compilation: Option<&str>) {
        for name in super::DIRECTIVES {
            let Some(values) = policy.directives.get(name) else {
                continue;
            };
            let broad = has(values, "value.cspEval");
            let wasm = has(values, "value.cspWasmEval");
            if !broad && !wasm {
                continue;
            }
            if Some(name) != compilation {
                self.push_key(name, "csp.evalNotSelected");
                continue;
            }
            let effect = if broad {
                "csp.evalBroad"
            } else {
                "csp.evalWasm"
            };
            self.push_key(name, effect);
            if broad && wasm {
                self.push_key(name, "csp.evalWasmRedundant");
            }
            self.push_key(name, "csp.evalScope");
        }
    }
}

pub(super) fn source_notes(policy: &Policy, language: Language) -> SourceNotes {
    let mut selection = Selection::default();
    let mut assessments = Vec::new();
    for context in contexts() {
        // Presence, not the source-list contents, stops fallback resolution.
        let selected = context
            .chain
            .iter()
            .position(|name| policy.directives.contains_key(name));
        let name = selected.map(|i| context.chain[i].as_str());
        if let Some(assessment) = &context.url_assessment {
            let value = assess_urls(assessment, name, policy, language);
            assessments.push((assessment.label_key.as_str(), value));
        }
        selection.add(context, name, selected.is_some_and(|i| i > 0));
        if let Some(name) = name {
            selection.add_keywords(context, name, &policy.directives[name]);
        }
    }

    let mut notes = NoteWriter {
        language,
        directives: BTreeMap::new(),
    };
    let mut absent = None;
    for (name, fallback, labels) in selection.groups {
        let key = if fallback {
            "csp.sourceFallback"
        } else {
            "csp.sourceDirect"
        };
        match name {
            Some(name) => notes.push_with_contexts(name, key, &labels),
            None => absent = Some(notes.contexts(&labels)),
        }
    }
    for (name, (labels, attributes)) in selection.inline {
        notes.push_with_contexts(name, "csp.inlineOverride", &labels);
        if attributes {
            notes.push_key(name, "csp.inlineAttributes");
        }
    }
    for (name, keys) in selection.strict_dynamic {
        for key in keys {
            notes.push_key(name, key);
        }
    }
    for (name, group) in selection.attribute_hashes {
        notes.push_with_contexts(name, "csp.unsafeHashesAttributes", &group.labels);
        if group.no_hash {
            notes.push_with_contexts(name, "csp.unsafeHashesNoHash", &group.labels);
        }
        if !group.broad_labels.is_empty() {
            notes.push_with_contexts(name, "csp.unsafeHashesBroadInline", &group.broad_labels);
        }
    }
    notes.push_compilation(policy, selection.compilation);
    SourceNotes {
        directives: notes.directives,
        absent,
        assessments,
    }
}

/// Where one use may load from, in words, and the directive that says so.
fn assess_urls(
    assessment: &UrlAssessment,
    name: Option<&str>,
    policy: &Policy,
    language: Language,
) -> String {
    let Some(name) = name else {
        return language.text(&assessment.missing_key).to_owned();
    };
    let key = url_assessment_key(&policy.directives[name]);
    language
        .text("csp.urlSelected")
        .replace("{assessment}", language.text(key))
        .replace("{name}", name)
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
    fn csp_source_catalog_lists_inspected_directives_and_their_fallbacks() {
        let count = |wanted: fn(&Context) -> bool| contexts().iter().filter(|c| wanted(c)).count();
        assert_eq!(contexts().len(), 15);
        assert_eq!(count(|c| c.url_assessment.is_some()), 3);
        assert_eq!(count(|c| c.compilation), 1);
        assert_eq!(count(|c| c.inline_label_key.is_some()), 4);
        assert_eq!(count(|c| c.inline_attribute), 2);
        assert_eq!(count(|c| c.strict_dynamic_note_key.is_some()), 2);
        let mut labels = BTreeSet::new();
        let mut primaries = BTreeSet::new();
        for context in contexts() {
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
        }
    }

    #[test]
    fn csp_source_catalog_gives_each_directive_only_the_notes_that_apply() {
        let only = |context: &Context, directives: &[&str]| {
            assert!(
                directives.contains(&context.chain[0].as_str()),
                "{:?}",
                context.chain
            );
        };
        for context in contexts() {
            if context.compilation {
                assert_eq!(context.chain, ["script-src", "default-src"]);
                assert!(context.inline_label_key.is_none());
                assert!(context.strict_dynamic_note_key.is_none());
            }
            if context.url_assessment.is_some() {
                only(context, &["object-src", "base-uri", "form-action"]);
            }
            if context.strict_dynamic_note_key.is_some() {
                only(context, &["script-src-elem", "script-src-attr"]);
            }
            assert!(!context.inline_attribute || context.inline_label_key.is_some());
        }
    }

    #[test]
    fn csp_source_catalog_has_complete_translations() {
        for context in contexts() {
            let assessment = context.url_assessment.as_ref();
            let keys = [
                Some(&context.label_key),
                context.inline_label_key.as_ref(),
                context.strict_dynamic_note_key.as_ref(),
                assessment.map(|a| &a.label_key),
                assessment.map(|a| &a.missing_key),
            ];
            for key in keys.into_iter().flatten() {
                for language in [Language::En, Language::Pl] {
                    assert_ne!(language.text(key), key);
                }
            }
        }
    }
}
