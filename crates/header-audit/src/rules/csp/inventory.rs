pub use super::hosts::HostSource;
use super::hosts::{HostBudget, project};
use super::{DIRECTIVES, MAX_DIRECTIVES, MAX_POLICIES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// Independent per disposition. A long list cannot crowd out the other mode
// or inflate an otherwise small response beyond the saved report budget.
const MAX_SOURCE_CATEGORIES: usize = 128;
const TOKENS: &[(&str, &str)] = &[
    ("*", "value.wildcard"),
    ("'self'", "value.cspSelf"),
    ("'none'", "value.cspNone"),
    ("'unsafe-inline'", "value.cspInline"),
    ("'unsafe-eval'", "value.cspEval"),
    ("'wasm-unsafe-eval'", "value.cspWasmEval"),
    ("'strict-dynamic'", "value.cspStrictDynamic"),
    ("'unsafe-hashes'", "value.cspUnsafeHashes"),
    ("http:", "value.httpScheme"),
    ("https:", "value.httpsScheme"),
    ("data:", "value.dataScheme"),
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CspInventory {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforced: Option<PolicyList>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_only: Option<PolicyList>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PolicyList {
    Policies(Vec<Policy>),
    Unsupported,
    Limit,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub directives: BTreeMap<String, Vec<String>>,
    pub other_directives: bool,
    /// Recognized hosts by directive. An empty map means none were recognized.
    pub host_sources: BTreeMap<String, Vec<HostSource>>,
    /// Counts after the first declaration, for recognized directives only.
    /// An empty map means no recognized directive was repeated.
    pub duplicate_directives: BTreeMap<String, u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_policy_names"
    )]
    pub trusted_types_policy_names: Option<Vec<String>>,
}

fn deserialize_policy_names<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(deserializer).map(Some)
}

pub(super) struct InventoryBuilder {
    list: PolicyList,
    categories: usize,
    hosts: HostBudget,
    names: super::trusted_policies::NameBudget,
}

impl InventoryBuilder {
    pub(super) fn new() -> Self {
        Self {
            list: PolicyList::Policies(Vec::new()),
            categories: 0,
            hosts: HostBudget::default(),
            names: super::trusted_policies::NameBudget::default(),
        }
    }

    pub(super) fn record(
        &mut self,
        sources: &[Option<&str>; DIRECTIVES.len()],
        duplicates: &[u16; DIRECTIVES.len()],
        other_directives: bool,
    ) {
        let PolicyList::Policies(policies) = &mut self.list else {
            return;
        };
        let mut policy = Policy {
            other_directives,
            duplicate_directives: DIRECTIVES
                .iter()
                .zip(duplicates)
                .filter(|(_, count)| **count > 0)
                .map(|(name, count)| ((*name).to_owned(), *count))
                .collect(),
            ..Policy::default()
        };
        for (name, source) in DIRECTIVES.iter().zip(sources) {
            if let Some(source) = source {
                let projection = if *name == "sandbox" {
                    Some((super::sandbox::categories(source), Vec::new()))
                } else if *name == "upgrade-insecure-requests" {
                    Some((super::upgrade::categories(source), Vec::new()))
                } else if *name == "require-trusted-types-for" {
                    Some((super::trusted_types::categories(source), Vec::new()))
                } else if *name == "trusted-types" {
                    super::trusted_policies::project(source, &mut self.names).map(
                        |(values, names)| {
                            if !names.is_empty() {
                                policy.trusted_types_policy_names = Some(names);
                            }
                            (values, Vec::new())
                        },
                    )
                } else {
                    categories(source, &mut self.hosts)
                };
                let Some((values, hosts)) = projection else {
                    self.list = PolicyList::Limit;
                    return;
                };
                self.categories += values.len();
                if self.categories > MAX_SOURCE_CATEGORIES {
                    self.list = PolicyList::Limit;
                    return;
                }
                policy.directives.insert((*name).to_owned(), values);
                if !hosts.is_empty() {
                    policy.host_sources.insert((*name).to_owned(), hosts);
                }
            }
        }
        policies.push(policy);
    }

    pub(super) fn finish(self) -> PolicyList {
        self.list
    }
}

/// The category of one source expression, the same one the inventory records, so
/// the verdict and the details never disagree about what a source is.
pub(super) fn source_category(token: &str) -> &'static str {
    match TOKENS.iter().find(|(s, _)| s.eq_ignore_ascii_case(token)) {
        Some(&(_, key)) => key,
        None if project(token).is_some() => "value.cspHosts",
        None => opaque_source_category(token),
    }
}

fn categories(source: &str, budget: &mut HostBudget) -> Option<(Vec<String>, Vec<HostSource>)> {
    let mut present = [false; TOKENS.len()];
    let mut additional = std::collections::BTreeSet::new();
    let mut hosts: Vec<HostSource> = Vec::new();
    for token in source.split_ascii_whitespace() {
        if let Some(index) = TOKENS
            .iter()
            .position(|(s, _)| s.eq_ignore_ascii_case(token))
        {
            present[index] = true;
        } else if let Some((source, path_omitted)) = project(token) {
            additional.insert("value.cspHosts");
            if !hosts
                .iter()
                .any(|h| h.path_omitted == path_omitted && h.source.eq_ignore_ascii_case(source))
            {
                if !budget.accept(source) {
                    return None;
                }
                hosts.push(HostSource {
                    source: source.to_ascii_lowercase(),
                    path_omitted,
                });
            }
        } else {
            additional.insert(opaque_source_category(token));
        }
    }
    let mut values: Vec<_> = TOKENS
        .iter()
        .zip(present)
        .filter(|(_, seen)| *seen)
        .map(|((_, key), _)| (*key).to_owned())
        .collect();
    values.extend(additional.into_iter().map(str::to_owned));
    if values.is_empty() {
        values.push("value.emptyList".to_owned());
    }
    Some((values, hosts))
}

// Recognize the CSP source grammar without retaining the payload. This says
// nothing about nonce randomness, digest length, or a match in the document.
fn opaque_source_category(token: &str) -> &'static str {
    let Some((kind, payload)) = token
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .and_then(|s| s.split_once('-'))
    else {
        return "value.otherExpressions";
    };
    let body = payload.trim_end_matches('=');
    if body.is_empty()
        || payload.len() - body.len() > 2
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
    {
        return "value.otherExpressions";
    }
    if kind.eq_ignore_ascii_case("nonce") {
        "value.cspNonce"
    } else if ["sha256", "sha384", "sha512"]
        .iter()
        .any(|k| kind.eq_ignore_ascii_case(k))
    {
        "value.cspHash"
    } else {
        "value.otherExpressions"
    }
}

impl PolicyList {
    fn valid(&self) -> bool {
        let Self::Policies(policies) = self else {
            return true;
        };
        if policies.len() > MAX_POLICIES {
            return false;
        }
        let mut directives = 0;
        let mut categories = 0;
        let mut host_budget = HostBudget::default();
        let mut name_budget = super::trusted_policies::NameBudget::default();
        for policy in policies {
            if let Some(names) = &policy.trusted_types_policy_names
                && (!policy.directives.contains_key("trusted-types")
                    || names.iter().any(|n| !name_budget.accept(n)))
            {
                return false;
            }
            for (name, count) in &policy.duplicate_directives {
                if *count == 0
                    || usize::from(*count) >= MAX_DIRECTIVES
                    || !policy.directives.contains_key(name)
                {
                    return false;
                }
                directives += usize::from(*count);
                if directives > MAX_DIRECTIVES {
                    return false;
                }
            }
            for (name, sources) in &policy.host_sources {
                if sources.is_empty()
                    || !policy
                        .directives
                        .get(name)
                        .is_some_and(|v| v.iter().any(|k| k == "value.cspHosts"))
                {
                    return false;
                }
                for (i, host) in sources.iter().enumerate() {
                    if !host_budget.accept(&host.source)
                        || sources[..i].contains(host)
                        || !host.valid()
                    {
                        return false;
                    }
                }
            }
            if policy.directives.is_empty() && !policy.other_directives {
                return false;
            }
            directives += policy.directives.len() + usize::from(policy.other_directives);
            for (name, values) in &policy.directives {
                if name == "trusted-types" {
                    if !super::trusted_policies::valid(
                        values,
                        policy.trusted_types_policy_names.as_deref(),
                    ) {
                        return false;
                    }
                    categories += values.len();
                    continue;
                }
                if name == "require-trusted-types-for" {
                    if !super::trusted_types::valid(values) {
                        return false;
                    }
                    categories += values.len();
                    continue;
                }
                if name == "upgrade-insecure-requests" {
                    if !super::upgrade::valid(values) {
                        return false;
                    }
                    categories += values.len();
                    continue;
                }
                if name == "sandbox" {
                    if !super::sandbox::valid(values) {
                        return false;
                    }
                    categories += values.len();
                    continue;
                }
                if !DIRECTIVES.contains(&name.as_str())
                    || values.is_empty()
                    || values.len() > TOKENS.len() + 4
                    || (values.iter().any(|v| v == "value.cspHosts")
                        && !policy.host_sources.contains_key(name))
                {
                    return false;
                }
                categories += values.len();
                for (i, key) in values.iter().enumerate() {
                    if values[..i].contains(key)
                        || !(TOKENS.iter().any(|(_, known)| known == key)
                            || matches!(
                                key.as_str(),
                                "value.otherExpressions"
                                    | "value.cspNonce"
                                    | "value.cspHash"
                                    | "value.cspHosts"
                            )
                            || (key == "value.emptyList" && values.len() == 1))
                    {
                        return false;
                    }
                }
            }
        }
        directives <= MAX_DIRECTIVES && categories <= MAX_SOURCE_CATEGORIES
    }
}

impl CspInventory {
    pub(crate) fn append_rows(
        &self,
        rows: &mut Vec<(String, String)>,
        language: crate::text::Language,
    ) {
        let t = |key| language.text(key);
        for (mode, list) in [
            ("value.enforcement", &self.enforced),
            ("value.reportOnly", &self.report_only),
        ] {
            match list {
                None => {}
                Some(PolicyList::Unsupported) => {
                    rows.push((t(mode).to_owned(), t("csp.unsupported").to_owned()));
                }
                Some(PolicyList::Limit) => {
                    rows.push((t(mode).to_owned(), t("csp.limit").to_owned()));
                }
                Some(PolicyList::Policies(policies)) if policies.is_empty() => {
                    rows.push((t(mode).to_owned(), t("csp.empty").to_owned()));
                }
                Some(PolicyList::Policies(policies)) => {
                    for (index, policy) in policies.iter().enumerate() {
                        let label = t("csp.policy")
                            .replace("{mode}", t(mode))
                            .replace("{number}", &(index + 1).to_string());
                        PolicyRows {
                            policy,
                            label: &label,
                            report_only: mode == "value.reportOnly",
                            language,
                        }
                        .append(rows);
                    }
                }
            }
        }
        self.append_scope_rows(rows, language);
    }

    /// What the rows above cannot say, once for the whole check.
    fn append_scope_rows(&self, rows: &mut Vec<(String, String)>, language: crate::text::Language) {
        let policies = || {
            [&self.enforced, &self.report_only]
                .into_iter()
                .filter_map(|list| match list {
                    Some(PolicyList::Policies(policies)) => Some(policies),
                    _ => None,
                })
                .flatten()
        };
        let mut push = |label, text| {
            rows.push((
                language.text(label).to_owned(),
                language.text(text).to_owned(),
            ));
        };
        if policies().next().is_some() {
            push("csp.urlScopeLabel", "csp.urlScope");
            push("csp.sourceScopeLabel", "csp.sourceScope");
            push("csp.duplicatesScopeLabel", "csp.duplicatesScope");
        }
        if policies().any(|policy| !policy.host_sources.is_empty()) {
            push("csp.hostScopeLabel", "csp.hostScope");
        }
    }

    pub(crate) fn valid(&self) -> bool {
        (self.enforced.is_some() || self.report_only.is_some())
            && self.enforced.as_ref().is_none_or(PolicyList::valid)
            && self.report_only.as_ref().is_none_or(PolicyList::valid)
    }
}

/// One policy as rows of the check's technical details.
struct PolicyRows<'a> {
    policy: &'a Policy,
    /// The mode and the number of the policy, such as "Enforced policy 1".
    label: &'a str,
    report_only: bool,
    language: crate::text::Language,
}

impl PolicyRows<'_> {
    fn append(&self, rows: &mut Vec<(String, String)>) {
        let t = |key| self.language.text(key);
        let notes = super::selection::source_notes(self.policy, self.language);
        for (name, sources) in &self.policy.directives {
            let label = t("csp.directive")
                .replace("{policy}", self.label)
                .replace("{name}", name);
            let value = self.special(name, sources).unwrap_or_else(|| {
                self.sources(name, sources)
                    + &none_note(sources, self.language)
                    + notes
                        .directives
                        .get(name.as_str())
                        .map_or("", String::as_str)
            });
            rows.push((label, value));
        }
        for (key, mut value) in notes.assessments {
            if self.report_only {
                value.push('\n');
                value.push_str(t("csp.reportOnlyNotice"));
            }
            rows.push((self.labelled(key), value));
        }
        if self.policy.other_directives {
            rows.push((self.label.to_owned(), t("csp.otherDirectives").to_owned()));
        }
        if let Some(contexts) = notes.absent {
            rows.push((self.labelled("csp.sourceAbsent"), contexts));
        }
        rows.push((self.labelled("csp.duplicatesLabel"), self.repeats()));
    }

    fn labelled(&self, key: &str) -> String {
        self.language.text(key).replace("{policy}", self.label)
    }

    /// The value of a directive that holds settings rather than sources: each setting,
    /// then what it is used for and what limits it, one per line.
    fn special(&self, name: &str, values: &[String]) -> Option<String> {
        let names = self
            .policy
            .trusted_types_policy_names
            .as_deref()
            .unwrap_or_default();
        let (uses, explanations) = match name {
            "sandbox" => super::sandbox::notes(values, self.report_only),
            "upgrade-insecure-requests" => super::upgrade::notes(values, self.report_only),
            "require-trusted-types-for" => super::trusted_types::notes(values, self.report_only),
            "trusted-types" => super::trusted_policies::notes(values, names, self.report_only),
            _ => return None,
        };
        let t = |key: &str| self.language.text(key).to_owned();
        let mut lines = Vec::new();
        for key in values {
            if key == "value.cspPolicyNames" {
                let named = |name: &String| t("csp.policyName").replace("{name}", name);
                lines.extend(names.iter().map(named));
            } else {
                lines.push(t(key));
            }
        }
        lines.extend(uses.into_iter().map(t));
        lines.extend(explanations.into_iter().map(t));
        Some(lines.join("\n"))
    }

    fn sources(&self, name: &str, sources: &[String]) -> String {
        let hosts = || match self.policy.host_sources.get(name) {
            Some(hosts) => {
                let hosts: Vec<_> = hosts.iter().map(|h| h.display(self.language)).collect();
                hosts.join(", ")
            }
            None => self.language.text("value.unassessed").to_owned(),
        };
        let shown: Vec<_> = sources
            .iter()
            .map(|key| match key.as_str() {
                "value.cspHosts" => hosts(),
                key => self.language.text(key).to_owned(),
            })
            .collect();
        shown.join(", ")
    }

    /// Directives the policy repeats, which browsers ignore after the first.
    fn repeats(&self) -> String {
        let counts = &self.policy.duplicate_directives;
        if counts.is_empty() {
            return self.language.text("csp.duplicatesNone").to_owned();
        }
        let repeats: Vec<_> = counts
            .iter()
            .map(|(name, count)| {
                self.language
                    .text("csp.duplicateCount")
                    .replace("{name}", name)
                    .replace("{count}", &count.to_string())
            })
            .collect();
        repeats.join(", ")
    }
}

// Saved categories establish coexistence, not effective browser permissions.
// The parser has already discarded later declarations of the same directive.
fn none_note(sources: &[String], language: crate::text::Language) -> String {
    if sources.len() < 2 || !sources.iter().any(|key| key == "value.cspNone") {
        return String::new();
    }
    let key = if sources.iter().any(|key| key == "value.otherExpressions") {
        "csp.noneUnrecognized"
    } else {
        "csp.noneMixed"
    };
    format!("\n{}", language.text(key))
}
