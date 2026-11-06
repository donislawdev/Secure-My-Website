//! Small, closed categories for the configuration visible in a response.
use crate::{ObservedSettings, text::Language};
use serde::Serialize;

impl ObservedSettings {
    pub fn display_rows(&self, check: &str, language: Language) -> Vec<(String, String)> {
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
                if let Some(key) = self.nosniff {
                    rows.push(("finding.observed", t(key).to_owned()));
                }
            }
            "cors" => {
                if let Some(origin) = &self.cors_origin {
                    rows.push(("finding.corsOrigin", origin.clone()));
                }
            }
            "https" => {
                if let Some(cert) = &self.certificate {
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
        rows
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PermissionScope {
    #[default]
    Undeclared,
    Empty,
    SelfOnly,
    AnyOrigin,
    OriginList,
    Unassessed,
}

impl PermissionScope {
    fn key(self) -> &'static str {
        match self {
            Self::Undeclared => "value.undeclared",
            Self::Empty => "value.emptyAllowlist",
            Self::SelfOnly => "value.selfOnly",
            Self::AnyOrigin => "value.anyOrigin",
            Self::OriginList => "value.originList",
            Self::Unassessed => "value.unassessed",
        }
    }
}

#[derive(Default)]
pub(crate) struct Permissions {
    pub camera: PermissionScope,
    pub microphone: PermissionScope,
    pub geolocation: PermissionScope,
}

impl Permissions {
    pub fn detail(&self) -> &'static str {
        let scopes = [self.camera, self.microphone, self.geolocation];
        if scopes.contains(&PermissionScope::AnyOrigin) {
            "detail.permissionsAnyOrigin"
        } else if scopes.contains(&PermissionScope::Unassessed) {
            "detail.permissionsPartial"
        } else if scopes == [PermissionScope::Undeclared; 3] {
            "detail.permissionsOther"
        } else {
            "detail.permissionsFeatures"
        }
    }

    pub fn facts(&self) -> [SettingFact; 3] {
        [
            SettingFact::new("fact.permissions.camera", self.camera.key()),
            SettingFact::new("fact.permissions.microphone", self.microphone.key()),
            SettingFact::new("fact.permissions.geolocation", self.geolocation.key()),
        ]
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
