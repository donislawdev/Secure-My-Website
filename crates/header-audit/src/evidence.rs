//! Small, closed categories for the configuration visible in a response.
use crate::{ObservedHsts, ObservedSettings, certificate::CertificateSummary, text::Language};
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
    pub fn rows(&self, check: &str, language: Language) -> Vec<Row> {
        let mut rows = self.rows_before_facts(check, language);
        for group in self.facts.chunk_by(|a, b| a.label_key == b.label_key) {
            if group[0].belongs_to(check) {
                let values: Vec<_> = group.iter().map(|f| language.text(f.value_key)).collect();
                rows.push((group[0].label_key, values.join(", ")));
            }
        }
        rows.extend(self.rows_after_facts(check, language));
        rows
    }

    fn rows_before_facts(&self, check: &str, language: Language) -> Vec<Row> {
        let page = self.page.as_ref();
        match check {
            "hsts" => rows_of(self.hsts.as_ref(), |hsts| vec![hsts_row(hsts, language)]),
            "https" => rows_of(self.certificate.as_ref(), |c| certificate_rows(c, language)),
            "nosniff" => {
                let mut rows = rows_of(self.content_type.as_ref(), |declared| {
                    vec![("contentType.label", declared.display(language))]
                });
                rows.extend(
                    self.nosniff
                        .map(|key| ("finding.observed", language.text(key).to_owned())),
                );
                rows
            }
            "cors" => {
                let origin = |origin: &String| vec![("finding.corsOrigin", origin.clone())];
                let mut rows = rows_of(self.cors_origin.as_ref(), origin);
                rows.extend(rows_of(self.cors_exposure.as_ref(), |exposure| {
                    exposure.exposure_rows(language)
                }));
                rows
            }
            "csp" => rows_of(page, |page| page.display_rows(language)),
            "mixed" => rows_of(page, |page| page.mixed_rows(language)),
            "cspload" => rows_of(page, |page| page.csp_load_rows(language)),
            "integrity" => {
                let mut rows = rows_of(page, |page| page.integrity_rows(language));
                rows.extend(rows_of(self.integrity_policy.as_ref(), |policies| {
                    policies.display_rows(language)
                }));
                rows
            }
            "referrer" => rows_of(page.and_then(|page| page.referrer_meta.as_ref()), |meta| {
                vec![("page.referrerMeta", meta.clone())]
            }),
            "redirect" => rows_of(self.http_entry.as_ref(), |e| e.display_rows(language)),
            "reporting" => rows_of(self.reporting.as_ref(), |r| r.display_rows(language)),
            "securitytxt" => rows_of(self.security_txt.as_ref(), |s| s.display_rows(language)),
            "caa" => rows_of(self.caa.as_ref(), |c| c.display_rows(language)),
            "dnssec" => rows_of(self.dnssec.as_ref(), |d| d.display_rows(language)),
            "ipv6" => rows_of(self.ipv6.as_ref(), |i| i.display_rows(language)),
            "spf" => rows_of(self.mail.as_ref(), |m| m.spf_rows(language)),
            "dmarc" => rows_of(self.mail.as_ref(), |m| m.dmarc_rows(language)),
            "mtasts" => rows_of(self.mta_sts.as_ref(), |m| m.display_rows(language)),
            "preloadlist" => rows_of(self.preload_list.as_ref(), |l| l.display_rows(language)),
            _ => Vec::new(),
        }
    }

    fn rows_after_facts(&self, check: &str, language: Language) -> Vec<Row> {
        match check {
            "https" => rows_of(self.old_tls.as_ref(), |old| old.display_rows(language)),
            "cache" => rows_of(self.cache.as_ref(), |cache| cache.rows(language)),
            "cors" => {
                let mut rows = rows_of(self.cors_max_age.as_ref(), |age| age.rows(language));
                rows.extend(rows_of(self.cors_requests.as_ref(), |l| l.rows(language)));
                rows.extend(rows_of(self.cors_probe.as_ref(), |p| {
                    p.display_rows(language)
                }));
                rows
            }
            _ => Vec::new(),
        }
    }
}

/// The key of a label and the text next to it.
type Row = (&'static str, String);

/// The rows of a setting, or none when the report does not have it.
fn rows_of<T>(setting: Option<&T>, rows: impl FnOnce(&T) -> Vec<Row>) -> Vec<Row> {
    setting.map(rows).unwrap_or_default()
}

/// What the HSTS header asks browsers to remember.
fn hsts_row(hsts: &ObservedHsts, language: Language) -> Row {
    let t = |key| language.text(key);
    let seconds = hsts.max_age_seconds.as_deref();
    let subdomains = if hsts.include_subdomains {
        "observed.included"
    } else {
        "observed.omitted"
    };
    (
        "finding.observed",
        t("observed.hstsSettings")
            .replace("{seconds}", seconds.unwrap_or(t("observed.ageOverflow")))
            .replace("{subdomains}", t(subdomains)),
    )
}

fn certificate_rows(certificate: &CertificateSummary, language: Language) -> Vec<Row> {
    let t = |key| language.text(key);
    let unassessed = || t("value.unassessed").to_owned();
    let mut rows = vec![
        ("cert.issued", certificate.issued_utc.clone()),
        ("cert.expires", certificate.expires_utc.clone()),
    ];
    if !certificate.san_names.is_empty() {
        rows.push(("cert.sanList", certificate.san_names.join(", ")));
    }
    let issuer = certificate.issuer_common_name.clone();
    rows.push(("cert.issuer", issuer.unwrap_or_else(unassessed)));
    if let Some(organization) = &certificate.issuer_organization {
        rows.push(("cert.issuerOrganization", organization.clone()));
    }
    let counts = certificate.san_counts.as_ref().map(|counts| {
        t("cert.sanCounts")
            .replace("{dns}", &counts.dns.to_string())
            .replace("{ip}", &counts.ip.to_string())
    });
    rows.push(("cert.san", counts.unwrap_or_else(unassessed)));
    rows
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
