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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_host_sources"
    )]
    pub host_sources: Option<BTreeMap<String, Vec<HostSource>>>,
    /// Counts after the first declaration, for recognized directives only.
    /// None means unrecorded, while an empty map means checked without repeats.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_duplicate_directives"
    )]
    pub duplicate_directives: Option<BTreeMap<String, u16>>,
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

fn deserialize_duplicate_directives<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, u16>>, D::Error> {
    BTreeMap::deserialize(deserializer).map(Some)
}

fn deserialize_host_sources<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, Vec<HostSource>>>, D::Error> {
    BTreeMap::deserialize(deserializer).map(Some)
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
            host_sources: Some(BTreeMap::new()),
            duplicate_directives: Some(
                DIRECTIVES
                    .iter()
                    .zip(duplicates)
                    .filter(|(_, count)| **count > 0)
                    .map(|(name, count)| ((*name).to_owned(), *count))
                    .collect(),
            ),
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
                    policy
                        .host_sources
                        .as_mut()
                        .unwrap()
                        .insert((*name).to_owned(), hosts);
                }
            }
        }
        policies.push(policy);
    }

    pub(super) fn finish(self) -> PolicyList {
        self.list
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
            if let Some(duplicates) = &policy.duplicate_directives {
                for (name, count) in duplicates {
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
            }
            if let Some(hosts) = &policy.host_sources {
                for (name, sources) in hosts {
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
                        && !policy
                            .host_sources
                            .as_ref()
                            .is_some_and(|h| h.contains_key(name)))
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
            let Some(list) = list else { continue };
            let status = match list {
                PolicyList::Unsupported => Some("csp.unsupported"),
                PolicyList::Limit => Some("csp.limit"),
                PolicyList::Policies(policies) if policies.is_empty() => Some("csp.empty"),
                PolicyList::Policies(_) => None,
            };
            if let Some(key) = status {
                rows.push((t(mode).to_owned(), t(key).to_owned()));
            }
            if let PolicyList::Policies(policies) = list {
                for (index, policy) in policies.iter().enumerate() {
                    let label = t("csp.policy")
                        .replace("{mode}", t(mode))
                        .replace("{number}", &(index + 1).to_string());
                    let notes = super::selection::source_notes(policy, language);
                    let assessments = notes.assessments;
                    for (name, sources) in &policy.directives {
                        if matches!(
                            name.as_str(),
                            "sandbox"
                                | "upgrade-insecure-requests"
                                | "require-trusted-types-for"
                                | "trusted-types"
                        ) {
                            let (uses, explanations) = if name == "sandbox" {
                                super::sandbox::notes(sources, mode == "value.reportOnly")
                            } else if name == "require-trusted-types-for" {
                                super::trusted_types::notes(sources, mode == "value.reportOnly")
                            } else if name == "trusted-types" {
                                super::trusted_policies::notes(
                                    sources,
                                    policy
                                        .trusted_types_policy_names
                                        .as_deref()
                                        .unwrap_or_default(),
                                    mode == "value.reportOnly",
                                )
                            } else {
                                super::upgrade::notes(sources, mode == "value.reportOnly")
                            };
                            rows.push((
                                t("csp.directive")
                                    .replace("{policy}", &label)
                                    .replace("{name}", name),
                                sources
                                    .iter()
                                    .flat_map(|key| {
                                        if key == "value.cspPolicyNames" {
                                            policy
                                                .trusted_types_policy_names
                                                .as_deref()
                                                .unwrap_or_default()
                                                .iter()
                                                .map(|name| {
                                                    t("csp.policyName").replace("{name}", name)
                                                })
                                                .collect()
                                        } else {
                                            vec![t(key).to_owned()]
                                        }
                                    })
                                    .chain(uses.into_iter().map(|key| t(key).to_owned()))
                                    .chain(explanations.into_iter().map(|key| t(key).to_owned()))
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            ));
                            continue;
                        }
                        rows.push((
                            t("csp.directive")
                                .replace("{policy}", &label)
                                .replace("{name}", name),
                            sources
                                .iter()
                                .map(|key| {
                                    if key == "value.cspHosts" {
                                        policy
                                            .host_sources
                                            .as_ref()
                                            .and_then(|h| h.get(name))
                                            .map(|hosts| {
                                                hosts
                                                    .iter()
                                                    .map(|host| host.display(language))
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            })
                                            .unwrap_or_else(|| t("value.unassessed").to_owned())
                                    } else {
                                        language.text(key).to_owned()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                                + &none_note(sources, language)
                                + notes
                                    .directives
                                    .get(name.as_str())
                                    .map(String::as_str)
                                    .unwrap_or(""),
                        ));
                    }
                    for (key, mut value) in assessments {
                        if mode == "value.reportOnly" {
                            value.push('\n');
                            value.push_str(t("csp.reportOnlyNotice"));
                        }
                        rows.push((t(key).replace("{policy}", &label), value));
                    }
                    if policy.other_directives {
                        rows.push((label.clone(), t("csp.otherDirectives").to_owned()));
                    }
                    if let Some(contexts) = notes.absent {
                        rows.push((t("csp.sourceAbsent").replace("{policy}", &label), contexts));
                    }
                    let repeats = match &policy.duplicate_directives {
                        None => t("csp.duplicatesUnrecorded").to_owned(),
                        Some(counts) if counts.is_empty() => t("csp.duplicatesNone").to_owned(),
                        Some(counts) => counts
                            .iter()
                            .map(|(name, count)| {
                                t("csp.duplicateCount")
                                    .replace("{name}", name)
                                    .replace("{count}", &count.to_string())
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                    };
                    rows.push((
                        t("csp.duplicatesLabel").replace("{policy}", &label),
                        repeats,
                    ));
                }
            }
        }
        if [&self.enforced, &self.report_only].into_iter().any(
            |list| matches!(list, Some(PolicyList::Policies(policies)) if !policies.is_empty()),
        ) {
            rows.push((
                t("csp.urlScopeLabel").to_owned(),
                t("csp.urlScope").to_owned(),
            ));
            rows.push((
                t("csp.sourceScopeLabel").to_owned(),
                t("csp.sourceScope").to_owned(),
            ));
            rows.push((
                t("csp.duplicatesScopeLabel").to_owned(),
                t("csp.duplicatesScope").to_owned(),
            ));
        }
        if [&self.enforced, &self.report_only].into_iter().any(|list| matches!(list, Some(PolicyList::Policies(policies)) if policies.iter().any(|p| p.host_sources.as_ref().is_some_and(|h| !h.is_empty())))) {
            rows.push((t("csp.hostScopeLabel").to_owned(), t("csp.hostScope").to_owned()));
        }
    }

    pub(crate) fn valid(&self) -> bool {
        (self.enforced.is_some() || self.report_only.is_some())
            && self.enforced.as_ref().is_none_or(PolicyList::valid)
            && self.report_only.as_ref().is_none_or(PolicyList::valid)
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
