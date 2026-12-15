//! Small, closed categories for the configuration visible in a response.
use crate::{ObservedSettings, text::Language};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::OnceLock};

pub(crate) fn valid_seconds(value: &str) -> bool {
    value.len() <= 20
        && value
            .parse::<u64>()
            .is_ok_and(|seconds| seconds.to_string() == value)
}

impl ObservedSettings {
    pub fn display_rows(&self, check: &str, language: Language) -> Vec<(String, String)> {
        if check == "permissions"
            && let Some(policies) = &self.permission_policies
        {
            return policies.display_rows(language);
        }
        if check == "cookies" {
            return self
                .cookies
                .as_ref()
                .map(|cookies| cookies.display_rows(language))
                .unwrap_or_default();
        }
        if check == "disclosure" {
            return self
                .disclosure
                .as_ref()
                .map(|disclosure| disclosure.display_rows(language))
                .unwrap_or_default();
        }
        if check == "isolation" {
            return self
                .isolation
                .map(|isolation| isolation.display_rows(language))
                .unwrap_or_default();
        }
        if check == "legacy" {
            return self
                .legacy
                .as_ref()
                .map(|legacy| legacy.display_rows(language))
                .unwrap_or_default();
        }
        if check == "exposedfiles" {
            return self
                .exposed_files
                .as_ref()
                .map(|files| files.display_rows(language))
                .unwrap_or_default();
        }
        let mut rows: Vec<_> = self
            .rows(check, language)
            .into_iter()
            .map(|(key, value)| (language.text(key).to_owned(), value))
            .collect();
        if check == "csp"
            && let Some(inventory) = &self.csp
        {
            inventory.append_rows(&mut rows, language);
        }
        rows
    }

    /// Localized display of validated settings, shared by text and Markdown.
    pub fn rows(&self, check: &str, language: Language) -> Vec<(&'static str, String)> {
        let t = |key| language.text(key);
        let mut rows = Vec::new();
        match check {
            "hsts" => {
                if let Some(hsts) = &self.hsts {
                    rows.push((
                        "finding.observed",
                        t("observed.hstsSettings")
                            .replace(
                                "{seconds}",
                                hsts.max_age_seconds
                                    .as_deref()
                                    .unwrap_or(t("observed.ageOverflow")),
                            )
                            .replace(
                                "{subdomains}",
                                t(if hsts.include_subdomains {
                                    "observed.included"
                                } else {
                                    "observed.omitted"
                                }),
                            ),
                    ));
                }
            }
            "nosniff" => {
                if let Some(declared) = &self.content_type {
                    rows.push(("contentType.label", declared.display(language)));
                }
                if let Some(key) = self.nosniff {
                    rows.push(("finding.observed", t(key).to_owned()));
                }
            }
            "cors" => {
                if let Some(origin) = &self.cors_origin {
                    rows.push(("finding.corsOrigin", origin.clone()));
                }
                if let Some(exposure) = &self.cors_exposure {
                    rows.extend(exposure.exposure_rows(language));
                }
            }
            "redirect" => {
                if let Some(entry) = &self.http_entry {
                    rows.extend(entry.display_rows(language));
                }
            }
            "csp" => {
                if let Some(page) = &self.page {
                    rows.extend(page.display_rows(language));
                }
            }
            "referrer" => {
                if let Some(policy) = self.page.as_ref().and_then(|p| p.referrer_meta.clone()) {
                    rows.push(("page.referrerMeta", policy));
                }
            }
            "mixed" => {
                if let Some(page) = &self.page {
                    rows.extend(page.mixed_rows(language));
                }
            }
            "integrity" => {
                if let Some(page) = &self.page {
                    rows.extend(page.integrity_rows(language));
                }
                if let Some(policies) = &self.integrity_policy {
                    rows.extend(policies.display_rows(language));
                }
            }
            "cspload" => {
                if let Some(page) = &self.page {
                    rows.extend(page.csp_load_rows(language));
                }
            }
            "reporting" => {
                if let Some(found) = &self.reporting {
                    rows.extend(found.display_rows(language));
                }
            }
            "securitytxt" => {
                if let Some(found) = &self.security_txt {
                    rows.extend(found.display_rows(language));
                }
            }
            "https" => {
                if let Some(cert) = &self.certificate {
                    rows.push(("cert.issued", cert.issued_utc.clone()));
                    rows.push(("cert.expires", cert.expires_utc.clone()));
                    if !cert.san_names.is_empty() {
                        rows.push(("cert.sanList", cert.san_names.join(", ")));
                    }
                    rows.push((
                        "cert.issuer",
                        cert.issuer_common_name
                            .as_deref()
                            .unwrap_or(t("value.unassessed"))
                            .to_owned(),
                    ));
                    rows.push((
                        "cert.san",
                        cert.san_counts
                            .as_ref()
                            .map(|counts| {
                                t("cert.sanCounts")
                                    .replace("{dns}", &counts.dns.to_string())
                                    .replace("{ip}", &counts.ip.to_string())
                            })
                            .unwrap_or_else(|| t("value.unassessed").to_owned()),
                    ));
                }
            }
            _ => {}
        }
        for group in self.facts.chunk_by(|a, b| a.label_key == b.label_key) {
            if group[0].belongs_to(check) {
                rows.push((
                    group[0].label_key,
                    group
                        .iter()
                        .map(|f| t(f.value_key))
                        .collect::<Vec<_>>()
                        .join(", "),
                ));
            }
        }
        if check == "cache"
            && let Some(cache) = &self.cache
        {
            rows.extend(cache.rows(language));
        }
        if check == "cors" {
            if let Some(age) = &self.cors_max_age {
                rows.extend(age.rows(language));
            }
            if let Some(lists) = &self.cors_requests {
                rows.extend(lists.rows(language));
            }
            if let Some(probe) = &self.cors_probe {
                rows.extend(probe.display_rows(language));
            }
        }
        rows
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PermissionScope {
    #[default]
    Undeclared,
    Empty,
    SelfOnly,
    AnyOrigin,
    Sources {
        includes_self: bool,
        origins: Vec<String>,
        unrecognized: bool,
    },
    Unassessed,
}

impl PermissionScope {
    fn display(&self, language: Language) -> String {
        let key = match self {
            Self::Undeclared => "value.undeclared",
            Self::Empty => "value.emptyAllowlist",
            Self::SelfOnly => "value.selfOnly",
            Self::AnyOrigin => "value.anyOrigin",
            Self::Sources {
                includes_self,
                origins,
                unrecognized,
            } => {
                let mut parts = Vec::new();
                if *includes_self {
                    parts.push(language.text("permissions.self"));
                }
                parts.extend(origins.iter().map(String::as_str));
                if *unrecognized {
                    parts.push(language.text("permissions.unrecognized"));
                }
                return parts.join(", ");
            }
            Self::Unassessed => "value.unassessed",
        };
        language.text(key).to_owned()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    pub camera: PermissionScope,
    pub microphone: PermissionScope,
    pub geolocation: PermissionScope,
    /// Every feature of the inspection catalog, in its order.
    pub additional: BTreeMap<String, PermissionScope>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionFeature {
    pub name: String,
    pub label_key: String,
}

/// Shared with the frontend. This is an inspection catalog, not browser support data.
pub fn additional_permission_features() -> &'static [PermissionFeature] {
    static FEATURES: OnceLock<Vec<PermissionFeature>> = OnceLock::new();
    FEATURES.get_or_init(|| {
        serde_json::from_str(include_str!("../../../resources/permission-features.json"))
            .expect("bundled permission features must be valid")
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionPolicies {
    pub enforced: PermissionPolicy,
    pub report_only: PermissionPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionPolicy {
    Missing,
    Invalid,
    Limited,
    Parsed(Permissions),
}

impl PermissionPolicy {
    fn state_key(&self) -> &'static str {
        match self {
            Self::Missing => "permissions.headerMissing",
            Self::Invalid => "permissions.headerInvalid",
            Self::Limited => "permissions.headerLimited",
            Self::Parsed(_) => "permissions.headerParsed",
        }
    }
}

impl PermissionPolicies {
    pub(crate) fn valid(&self) -> bool {
        [&self.enforced, &self.report_only]
            .iter()
            .all(|policy| match policy {
                PermissionPolicy::Parsed(features) => features.valid(),
                _ => true,
            })
    }

    pub fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let mut rows = Vec::new();
        for (mode, policy) in [
            ("permissions.enforced", &self.enforced),
            ("permissions.reportOnly", &self.report_only),
        ] {
            rows.push((
                language.text(mode).to_owned(),
                language.text(policy.state_key()).to_owned(),
            ));
            if let PermissionPolicy::Parsed(features) = policy {
                for (label, scope) in features.features() {
                    rows.push((
                        language
                            .text("permissions.featureLabel")
                            .replace("{mode}", language.text(mode))
                            .replace("{feature}", language.text(label)),
                        // Use neutral allowlist wording for both modes.
                        // An empty Report-Only allowlist never enforces a block.
                        if *scope == PermissionScope::Empty {
                            language.text("permissions.empty").to_owned()
                        } else {
                            scope.display(language)
                        },
                    ));
                }
            }
        }
        rows
    }
}

impl Permissions {
    pub(crate) fn for_inspection() -> Self {
        Self {
            additional: additional_permission_features()
                .iter()
                .map(|feature| (feature.name.clone(), PermissionScope::Undeclared))
                .collect(),
            ..Self::default()
        }
    }

    pub(crate) fn detail(&self) -> &'static str {
        if self
            .features()
            .any(|(_, s)| *s == PermissionScope::AnyOrigin)
        {
            "detail.permissionsAnyOrigin"
        } else if self.features().any(|(_, s)| {
            matches!(
                s,
                PermissionScope::Unassessed
                    | PermissionScope::Sources {
                        unrecognized: true,
                        ..
                    }
            )
        }) {
            "detail.permissionsPartial"
        } else if self
            .features()
            .all(|(_, s)| *s == PermissionScope::Undeclared)
        {
            "detail.permissionsOther"
        } else {
            "detail.permissionsFeatures"
        }
    }

    pub(crate) fn features(&self) -> impl Iterator<Item = (&'static str, &PermissionScope)> {
        [
            ("fact.permissions.camera", &self.camera),
            ("fact.permissions.microphone", &self.microphone),
            ("fact.permissions.geolocation", &self.geolocation),
        ]
        .into_iter()
        .chain(
            additional_permission_features()
                .iter()
                .filter_map(|feature| {
                    self.additional
                        .get(&feature.name)
                        .map(|scope| (feature.label_key.as_str(), scope))
                }),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingFact {
    pub label_key: &'static str,
    pub value_key: &'static str,
}

impl SettingFact {
    pub(crate) const fn new(label_key: &'static str, value_key: &'static str) -> Self {
        Self {
            label_key,
            value_key,
        }
    }

    pub fn belongs_to(&self, check: &str) -> bool {
        self.label_key.split('.').nth(1) == Some(check)
    }
}
