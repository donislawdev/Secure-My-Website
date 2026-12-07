//! Inspect the declared allowlists only. Frame inheritance and user permission
//! prompts are outside a response-header audit.
use crate::{
    Finding, ObservedSettings, Status,
    evidence::{
        PermissionPolicies, PermissionPolicy, PermissionScope as Scope, Permissions,
        additional_permission_features,
    },
};
use reqwest::{Url, header::HeaderMap};
use sfv::{BareItem, Dictionary, ListEntry, Parser, Version};
use std::collections::BTreeSet;

const MAX_POLICY_BYTES: usize = 4096;

pub(super) fn evaluate(headers: &HeaderMap, settings: &mut ObservedSettings) -> Finding {
    use PermissionPolicy::*;
    let enforced = inspect(headers, "permissions-policy");
    let report_only = inspect(headers, "permissions-policy-report-only");
    let detail = match (&enforced, &report_only) {
        (Missing, Missing) => "detail.permissionsMissing",
        (Invalid, _) => "detail.permissionsUnassessed",
        (Limited, _) => "detail.permissionsLimited",
        (_, Invalid | Limited) => "detail.permissionsReportIssue",
        (Missing, Parsed(_)) => "detail.permissionsReportOnly",
        (Parsed(features), _) => features.detail(),
    };
    // Declared restrictions pass. A header that changes nothing for the checked
    // features, or only reports, is no different from no header at all.
    let status = match detail {
        "detail.permissionsFeatures" => Status::Pass,
        "detail.permissionsMissing"
        | "detail.permissionsOther"
        | "detail.permissionsReportOnly" => Status::Info,
        _ => Status::Review,
    };
    settings.permission_policies = Some(PermissionPolicies {
        enforced,
        report_only,
    });
    super::finding("permissions", status, detail)
}

fn inspect(headers: &HeaderMap, name: &'static str) -> PermissionPolicy {
    if !headers.contains_key(name) {
        return PermissionPolicy::Missing;
    }
    match parse(headers, name) {
        Ok(features) => PermissionPolicy::Parsed(features),
        Err(state) => state,
    }
}

fn parse(headers: &HeaderMap, name: &'static str) -> Result<Permissions, PermissionPolicy> {
    let mut permissions = Permissions::for_inspection();
    let mut remaining = MAX_POLICY_BYTES;
    for field in headers.get_all(name) {
        remaining = remaining
            .checked_sub(field.as_bytes().len())
            .ok_or(PermissionPolicy::Limited)?;
        let dictionary: Dictionary = Parser::new(field.as_bytes())
            .with_version(Version::Rfc8941)
            .parse()
            .map_err(|_| PermissionPolicy::Invalid)?;
        for (name, slot) in [
            ("camera", &mut permissions.camera),
            ("microphone", &mut permissions.microphone),
            ("geolocation", &mut permissions.geolocation),
        ]
        .into_iter()
        .chain(
            permissions
                .additional
                .iter_mut()
                .map(|(name, slot)| (name.as_str(), slot)),
        ) {
            if let Some(entry) = dictionary.get(name) {
                // This collector does not attest field-line order. Do not choose
                // between declarations of the same feature in different lines.
                *slot = if *slot == Scope::Undeclared {
                    scope(entry)
                } else {
                    Scope::Unassessed
                };
            }
        }
    }
    Ok(permissions)
}

fn scope(entry: &ListEntry) -> Scope {
    let items = match entry {
        ListEntry::Item(item) => std::slice::from_ref(item),
        ListEntry::InnerList(list) => list.items.as_slice(),
    };
    let mut includes_self = false;
    let mut unrecognized = false;
    let mut origins = BTreeSet::new();
    for item in items {
        match &item.bare_item {
            BareItem::Token(t) if t.as_str() == "*" => return Scope::AnyOrigin,
            BareItem::Token(t) if t.as_str() == "self" => includes_self = true,
            BareItem::String(s) => match canonical_source(s.as_str()) {
                Some(origin) => {
                    origins.insert(origin);
                }
                None => unrecognized = true,
            },
            _ => unrecognized = true,
        }
    }
    if origins.is_empty() {
        match (includes_self, unrecognized) {
            (false, false) => return Scope::Empty,
            (true, false) => return Scope::SelfOnly,
            (false, true) => return Scope::Unassessed,
            (true, true) => {}
        }
    }
    Scope::Sources {
        includes_self,
        origins: origins.into_iter().collect(),
        unrecognized,
    }
}

// Never turn a path, credential or malformed URL into an apparently valid origin.
// Accept case and explicit default ports, but refuse other URL parser repairs.
fn canonical_source(source: &str) -> Option<String> {
    let source = source.strip_suffix('/').unwrap_or(source);
    let (scheme, authority) = source.split_once("://")?;
    let scheme = if scheme.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return None;
    };
    let (wildcard, authority) = authority
        .strip_prefix("*.")
        .map_or(("", authority), |rest| ("*.", rest));
    if !authority
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return None;
    }
    let url = Url::parse(&format!("{scheme}://{authority}")).ok()?;
    let host = url.host_str()?;
    if url.domain().is_some() {
        let name = host.strip_suffix('.').unwrap_or(host);
        if name.len() > 253
            || !name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
        {
            return None;
        }
    } else if !wildcard.is_empty() {
        return None;
    }
    let serialized = url.origin().ascii_serialization();
    let (_, canonical_authority) = serialized.split_once("://")?;
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    if !canonical_authority
        .eq_ignore_ascii_case(authority.strip_suffix(default_port).unwrap_or(authority))
    {
        return None;
    }
    Some(format!("{scheme}://{wildcard}{canonical_authority}"))
}

impl Permissions {
    pub(crate) fn valid(&self) -> bool {
        // A parsed policy records every catalog feature, declared or not.
        let catalog = additional_permission_features();
        if self.additional.len() != catalog.len()
            || catalog
                .iter()
                .any(|f| !self.additional.contains_key(&f.name))
        {
            return false;
        }
        let mut remaining = MAX_POLICY_BYTES;
        for (_, scope) in self.features() {
            if let Scope::Sources {
                includes_self,
                origins,
                unrecognized,
            } = scope
            {
                if origins.is_empty() && !(*includes_self && *unrecognized) {
                    return false;
                }
                let mut seen = BTreeSet::new();
                for origin in origins {
                    let Some(rest) = remaining.checked_sub(origin.len()) else {
                        return false;
                    };
                    remaining = rest;
                    if canonical_source(origin).as_ref() != Some(origin) || !seen.insert(origin) {
                        return false;
                    }
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_catalog_features_share_parsing_limits_and_summary_rules() {
        use crate::text::Language;
        use reqwest::header::HeaderValue;
        let catalog = additional_permission_features();
        assert_eq!(catalog.len(), 20);
        assert_eq!(
            catalog
                .iter()
                .map(|f| &f.name)
                .collect::<BTreeSet<_>>()
                .len(),
            20
        );
        assert_eq!(
            catalog
                .iter()
                .map(|f| &f.label_key)
                .collect::<BTreeSet<_>>()
                .len(),
            20
        );
        for feature in catalog {
            for language in [Language::En, Language::Pl] {
                assert_ne!(language.text(&feature.label_key), feature.label_key);
            }
            for (value, expected, detail) in [
                ("()", Scope::Empty, "detail.permissionsFeatures"),
                ("*", Scope::AnyOrigin, "detail.permissionsAnyOrigin"),
                ("self", Scope::SelfOnly, "detail.permissionsFeatures"),
                ("?1", Scope::Unassessed, "detail.permissionsPartial"),
                (
                    "(self \"https://Video.Example:443\" \"https://x.test/?private-canary\")",
                    Scope::Sources {
                        includes_self: true,
                        origins: vec!["https://video.example".into()],
                        unrecognized: true,
                    },
                    "detail.permissionsPartial",
                ),
            ] {
                let mut headers = HeaderMap::new();
                let field = format!("{}={value}", feature.name);
                for name in ["permissions-policy", "permissions-policy-report-only"] {
                    headers.insert(name, HeaderValue::from_str(&field).unwrap());
                }
                let mut settings = ObservedSettings::default();
                let finding = evaluate(&headers, &mut settings);
                assert_eq!(finding.detail_key, detail, "{}", feature.name);
                let policies = settings.permission_policies.unwrap();
                for policy in [&policies.enforced, &policies.report_only] {
                    let PermissionPolicy::Parsed(features) = policy else {
                        panic!("expected parsed policy")
                    };
                    assert_eq!(features.additional[&feature.name], expected);
                    assert_eq!(features.features().count(), 23);
                    assert!(features.valid());
                }
                assert!(
                    !serde_json::to_string(&policies)
                        .unwrap()
                        .contains("private-canary")
                );
            }
        }
        let mut headers = HeaderMap::new();
        headers.append(
            "permissions-policy",
            HeaderValue::from_static("usb=(), usb=*, private-canary=()"),
        );
        let PermissionPolicy::Parsed(first) = inspect(&headers, "permissions-policy") else {
            panic!("expected parsed policy")
        };
        assert_eq!(first.additional["usb"], Scope::AnyOrigin);
        assert_eq!(first.additional["hid"], Scope::Undeclared);
        headers.append(
            "permissions-policy",
            HeaderValue::from_static("usb=self, hid=()"),
        );
        let PermissionPolicy::Parsed(duplicate) = inspect(&headers, "permissions-policy") else {
            panic!("expected parsed policy")
        };
        assert_eq!(duplicate.additional["usb"], Scope::Unassessed);
        assert_eq!(duplicate.additional["hid"], Scope::Empty);
        assert!(
            !serde_json::to_string(&duplicate)
                .unwrap()
                .contains("private-canary")
        );
    }

    #[test]
    fn permissions_only_expose_web_authorities_and_dns_subdomain_patterns() {
        for (input, expected) in [
            ("HTTP://*.Video.Example:80/", "http://*.video.example"),
            (
                "https://xn--bcher-kva.example.:8443",
                "https://xn--bcher-kva.example.:8443",
            ),
            ("https://[::1]:8443", "https://[::1]:8443"),
            ("http://127.0.0.1", "http://127.0.0.1"),
        ] {
            assert_eq!(canonical_source(input).as_deref(), Some(expected));
        }
        for input in [
            "https://user:secret@example.test",
            "https://@example.test",
            "https://example.test/?token",
            "https://example.test#secret",
            "https://example.test/a/..",
            "https://example.test//",
            "https://example%2etest",
            "https://*.127.0.0.1",
            "https://*.[::1]",
            "https://*.*.test",
            "https://bad*.test",
            "https://xn--",
            "https://a..test",
            "https://.test",
            "http://127.1",
            "https://test:",
            "https://test:*",
            "https://test:65536",
            "https:",
            "file:///a",
            "https://test|private",
            "https://test\n",
            "https://example[private].test",
        ] {
            assert_eq!(canonical_source(input), None, "{input:?}");
        }
    }
}
