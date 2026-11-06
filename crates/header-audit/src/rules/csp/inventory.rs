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
    ("'strict-dynamic'", "value.cspStrictDynamic"),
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
}

pub(super) struct InventoryBuilder {
    list: PolicyList,
    categories: usize,
}

impl InventoryBuilder {
    pub(super) fn new() -> Self {
        Self {
            list: PolicyList::Policies(Vec::new()),
            categories: 0,
        }
    }

    pub(super) fn record(
        &mut self,
        sources: &[Option<&str>; DIRECTIVES.len()],
        other_directives: bool,
    ) {
        let PolicyList::Policies(policies) = &mut self.list else {
            return;
        };
        let mut policy = Policy {
            other_directives,
            ..Policy::default()
        };
        for (name, source) in DIRECTIVES.iter().zip(sources) {
            if let Some(source) = source {
                let values = categories(source);
                self.categories += values.len();
                if self.categories > MAX_SOURCE_CATEGORIES {
                    self.list = PolicyList::Limit;
                    return;
                }
                policy.directives.insert((*name).to_owned(), values);
            }
        }
        policies.push(policy);
    }

    pub(super) fn finish(self) -> PolicyList {
        self.list
    }
}

fn categories(source: &str) -> Vec<String> {
    let mut present = [false; TOKENS.len()];
    let mut additional = std::collections::BTreeSet::new();
    for token in source.split_ascii_whitespace() {
        if let Some(index) = TOKENS
            .iter()
            .position(|(s, _)| s.eq_ignore_ascii_case(token))
        {
            present[index] = true;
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
    values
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
        for policy in policies {
            if policy.directives.is_empty() && !policy.other_directives {
                return false;
            }
            directives += policy.directives.len() + usize::from(policy.other_directives);
            for (name, values) in &policy.directives {
                if !DIRECTIVES.contains(&name.as_str())
                    || values.is_empty()
                    || values.len() > TOKENS.len() + 3
                {
                    return false;
                }
                categories += values.len();
                for (i, key) in values.iter().enumerate() {
                    if values[..i].contains(key)
                        || !(TOKENS.iter().any(|(_, known)| known == key)
                            || matches!(
                                key.as_str(),
                                "value.otherExpressions" | "value.cspNonce" | "value.cspHash"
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
                    for (name, sources) in &policy.directives {
                        rows.push((
                            t("csp.directive")
                                .replace("{policy}", &label)
                                .replace("{name}", name),
                            sources
                                .iter()
                                .map(|key| language.text(key))
                                .collect::<Vec<_>>()
                                .join(", "),
                        ));
                    }
                    if policy.other_directives {
                        rows.push((label, t("csp.otherDirectives").to_owned()));
                    }
                }
            }
        }
    }

    pub(crate) fn valid(&self) -> bool {
        (self.enforced.is_some() || self.report_only.is_some())
            && self.enforced.as_ref().is_none_or(PolicyList::valid)
            && self.report_only.as_ref().is_none_or(PolicyList::valid)
    }
}
