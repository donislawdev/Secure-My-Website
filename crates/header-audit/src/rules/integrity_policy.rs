//! Integrity-Policy and Integrity-Policy-Report-Only (Subresource Integrity,
//! "processing an integrity policy" and "should request be blocked by
//! integrity policy"). Only some browsers support them; where they do, a
//! script or stylesheet of a covered kind loads only with integrity metadata
//! and a CORS request, even from the same site.

use super::reporting::{Item, dictionary};
use crate::page::{CodeItem, CodeKind, PageResource, ResourceKind, keep};
use http::HeaderMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IntegrityPolicies {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<IntegrityPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_only: Option<IntegrityPolicy>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IntegrityPolicy {
    /// What it covers. Empty when it covers nothing browsers apply.
    pub destinations: Vec<Destination>,
    /// Browsers ignore it, because it is not a Structured Fields dictionary.
    pub unreadable: bool,
    /// Scripts and stylesheets of the page it blocks, when the page was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<u32>,
    pub blocked_examples: Vec<PageResource>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Destination {
    Script,
    Style,
}

impl Destination {
    fn covers(self, kind: CodeKind) -> bool {
        matches!(
            (self, kind),
            (Self::Script, CodeKind::Script) | (Self::Style, CodeKind::Style)
        )
    }
}

/// Both headers, with what they would block on the page when `code` is known.
/// None when neither header was sent.
pub(super) fn inspect(headers: &HeaderMap, code: Option<&[CodeItem]>) -> Option<IntegrityPolicies> {
    let read = |name: &str| {
        let values: Vec<&str> = headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        headers
            .contains_key(name)
            .then(|| policy(&values.join(", "), code))
    };
    let found = IntegrityPolicies {
        enforced: read("integrity-policy"),
        report_only: read("integrity-policy-report-only"),
    };
    (found.enforced.is_some() || found.report_only.is_some()).then_some(found)
}

fn policy(value: &str, code: Option<&[CodeItem]>) -> IntegrityPolicy {
    let Some(members) = dictionary(value) else {
        return IntegrityPolicy {
            unreadable: true,
            blocked: code.map(|_| 0),
            ..IntegrityPolicy::default()
        };
    };
    let list = |key: &str| {
        members
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, item)| match item {
                Item::List(tokens) => tokens.as_slice(),
                _ => &[],
            })
    };
    // Without "inline" among the sources, nothing is blocked.
    let inline = list("sources").is_none_or(|sources| sources.iter().any(|s| s == "inline"));
    let blocked = list("blocked-destinations").unwrap_or_default();
    let destinations: Vec<Destination> = [
        ("script", Destination::Script),
        ("style", Destination::Style),
    ]
    .into_iter()
    .filter(|(name, _)| inline && blocked.iter().any(|token| token == name))
    .map(|(_, destination)| destination)
    .collect();
    let mut found = IntegrityPolicy {
        destinations,
        ..IntegrityPolicy::default()
    };
    if let Some(code) = code {
        let mut count = 0_u32;
        for item in code {
            let Some(url) = &item.url else { continue };
            if !item.checked && found.destinations.iter().any(|d| d.covers(item.kind)) {
                count = count.saturating_add(1);
                let kind = match item.kind {
                    CodeKind::Script => ResourceKind::Script,
                    CodeKind::Style => ResourceKind::Style,
                };
                keep(&mut found.blocked_examples, kind, url);
            }
        }
        found.blocked = Some(count);
    }
    found
}

impl IntegrityPolicy {
    pub(crate) fn blocks(&self) -> bool {
        self.blocked.is_some_and(|count| count > 0)
    }

    pub(crate) fn valid(&self) -> bool {
        let distinct =
            !(self.destinations.len() == 2 && self.destinations[0] == self.destinations[1]);
        self.destinations.len() <= 2
            && distinct
            && (!self.unreadable || self.destinations.is_empty())
            && self.blocked_examples.len() <= crate::page::MAX_EXAMPLES
            && self.blocked_examples.len() as u64 <= u64::from(self.blocked.unwrap_or(0))
            && self.blocked_examples.iter().all(|example| {
                matches!(example.kind, ResourceKind::Script | ResourceKind::Style)
                    && crate::http_entry::saved_address(&example.address)
            })
    }

    /// What it covers, and what it blocks on the page.
    fn display(&self, language: crate::text::Language) -> String {
        if self.unreadable {
            return language.text("integrityPolicy.unreadable").to_owned();
        }
        let covers = match self.destinations.as_slice() {
            [] => language.text("integrityPolicy.nothing"),
            [Destination::Script] => language.text("integrityPolicy.scripts"),
            [Destination::Style] => language.text("integrityPolicy.styles"),
            _ => language.text("integrityPolicy.scriptsStyles"),
        };
        match self.blocked {
            Some(count) => crate::text::fill(
                language.text("integrityPolicy.value"),
                &[
                    ("covers", covers.to_owned()),
                    ("blocked", count.to_string()),
                ]
                .into_iter()
                .collect(),
            ),
            None => covers.to_owned(),
        }
    }
}

impl IntegrityPolicies {
    pub(crate) fn valid(&self) -> bool {
        (self.enforced.is_some() || self.report_only.is_some())
            && self.enforced.as_ref().is_none_or(IntegrityPolicy::valid)
            && self.report_only.as_ref().is_none_or(IntegrityPolicy::valid)
    }

    pub(crate) fn display_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let mut rows = Vec::new();
        for (key, examples_key, policy) in [
            (
                "integrityPolicy.enforced",
                "integrityPolicy.blockedExamples",
                &self.enforced,
            ),
            (
                "integrityPolicy.reportOnly",
                "integrityPolicy.reportOnlyExamples",
                &self.report_only,
            ),
        ] {
            let Some(policy) = policy else { continue };
            rows.push((key, policy.display(language)));
            if !policy.blocked_examples.is_empty() {
                let shown: Vec<&str> = policy
                    .blocked_examples
                    .iter()
                    .map(|example| example.address.as_str())
                    .collect();
                rows.push((examples_key, shown.join(", ")));
            }
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::{Destination, inspect};
    use crate::page::{CodeItem, CodeKind};
    use http::{HeaderMap, HeaderValue};
    use reqwest::Url;

    fn item(kind: CodeKind, address: Option<&str>, checked: bool) -> CodeItem {
        CodeItem {
            kind,
            url: address.map(|a| Url::parse(a).unwrap()),
            nonce: None,
            meta_before: 0,
            uncertain: false,
            checked,
        }
    }

    #[test]
    fn policies_cover_and_block_as_the_sri_specification_says() {
        let code = [
            item(CodeKind::Script, Some("https://shop.test/own.js"), false),
            item(CodeKind::Script, Some("https://cdn.test/lib.js"), true),
            item(CodeKind::Script, None, false),
            item(CodeKind::Style, Some("https://cdn.test/s.css"), false),
        ];
        let judge = |pairs: &[(&'static str, &'static str)], code: Option<&[CodeItem]>| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.append(*name, HeaderValue::from_static(value));
            }
            inspect(&headers, code)
        };
        assert_eq!(judge(&[], Some(&code)), None);
        let found = judge(
            &[("integrity-policy", "blocked-destinations=(script)")],
            Some(&code),
        )
        .unwrap();
        let enforced = found.enforced.unwrap();
        // The same-site script counts too; the inline one is never requested.
        assert_eq!(
            (enforced.destinations.as_slice(), enforced.blocked),
            ([Destination::Script].as_slice(), Some(1))
        );
        assert_eq!(
            enforced.blocked_examples[0].address,
            "https://shop.test/own.js"
        );
        let found = judge(
            &[(
                "integrity-policy-report-only",
                "blocked-destinations=(script style), endpoints=(e)",
            )],
            Some(&code),
        )
        .unwrap();
        assert_eq!(
            (found.enforced, found.report_only.as_ref().unwrap().blocked),
            (None, Some(2))
        );
        // Sources without inline, unknown destinations or no page leave nothing blocked.
        for (value, blocked) in [
            ("blocked-destinations=(script), sources=()", Some(0)),
            ("blocked-destinations=(image)", Some(0)),
            ("blocked-destinations=script", Some(0)),
        ] {
            let found = judge(&[("integrity-policy", value)], Some(&code)).unwrap();
            assert_eq!(found.enforced.unwrap().blocked, blocked, "{value}");
        }
        let unread = judge(
            &[("integrity-policy", "blocked-destinations=(script")],
            None,
        )
        .unwrap();
        let unread = unread.enforced.unwrap();
        assert!(unread.unreadable && unread.blocked.is_none());
        assert!(unread.valid());
    }
}
