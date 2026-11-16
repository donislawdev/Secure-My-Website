use super::*;
use crate::{
    ObservedSettings,
    export::{ReportFormat, render_report},
    import::parse_report,
    text::Language,
};
use reqwest::header::HeaderValue;
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    input: String,
    values: Vec<String>,
    duplicates: u16,
}

#[test]
fn csp_trusted_types_survive_json_and_markdown_without_retaining_other_tokens() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/csp-trusted-types.json"
    ))
    .unwrap();
    for case in cases {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        for name in [
            "content-security-policy",
            "content-security-policy-report-only",
        ] {
            headers.insert(
                name,
                HeaderValue::from_str(&format!("{}, default-src 'none'", case.input)).unwrap(),
            );
        }
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert!(settings.csp.as_ref().unwrap().valid());
        let value = serde_json::to_value(&settings.csp).unwrap();
        for mode in ["enforced", "reportOnly"] {
            let policy = &value[mode]["policies"][0];
            assert_eq!(
                policy["directives"]["require-trusted-types-for"],
                serde_json::json!(case.values),
                "{}",
                case.input
            );
            assert_eq!(policy["otherDirectives"], false);
            assert!(policy["hostSources"].as_object().unwrap().is_empty());
            assert_eq!(
                policy["duplicateDirectives"]["require-trusted-types-for"]
                    .as_u64()
                    .unwrap_or(0),
                u64::from(case.duplicates)
            );
            assert!(
                value[mode]["policies"][1]["directives"]
                    .get("require-trusted-types-for")
                    .is_none()
            );
        }
        let report = crate::Report {
            settings: Some(settings),
            schema_version: 3,
            http_version: None,
            http3_probe: None,
            authentication: crate::auth::RequestAuthentication::None,
            origin: "https://example.test".into(),
            http_status: 200,
            redirects_followed: 0,
            redirect_stopped: false,
            header_count: headers.len(),
            elapsed_ms: 0,
            findings: crate::evaluate(
                &reqwest::Url::parse("https://example.test").unwrap(),
                200,
                &headers,
                false,
            )
            .unwrap(),
        };
        let json = render_report(&report, ReportFormat::Json, Language::En).unwrap();
        assert!(!String::from_utf8_lossy(&json).contains("secret"));
        let reopened = parse_report(&json).unwrap();
        assert_eq!(reopened.findings, report.findings);
        let script = case
            .values
            .iter()
            .any(|v| v == "value.cspTrustedTypesScript");
        let other = case
            .values
            .iter()
            .any(|v| v == "value.cspTrustedTypesOther");
        for language in [Language::En, Language::Pl] {
            let rows = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("csp", language);
            let md = String::from_utf8(
                render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "");
            for (key, expected) in [
                ("csp.trustedTypesRequired", usize::from(script)),
                ("csp.trustedTypesReported", usize::from(script)),
                ("csp.trustedTypesNoGroup", if script { 0 } else { 2 }),
                ("csp.trustedTypesOther", if other { 2 } else { 0 }),
                ("csp.trustedTypesInput", if script { 2 } else { 0 }),
                ("csp.trustedTypesSeparate", 2),
                ("csp.trustedTypesScope", 2),
            ] {
                assert_ne!(language.text(key), key);
                assert_eq!(
                    rows.iter()
                        .filter(|(_, text)| text.lines().any(|line| line == language.text(key)))
                        .count(),
                    expected,
                    "{}: {key}",
                    case.input
                );
                assert_eq!(
                    md.matches(language.text(key)).count(),
                    expected,
                    "{}: {key}",
                    case.input
                );
            }
            assert!(!md.contains(language.text("csp.noneMixed")));
        }
    }
}

#[test]
fn csp_trusted_types_validate_imports_and_bound_each_mode_independently() {
    let inventory = |name: &str, values: Vec<&str>| -> CspInventory {
        serde_json::from_value(serde_json::json!({"enforced":{"policies":[{"directives":{name:values},"otherDirectives":false}]}})).unwrap()
    };
    let name = "require-trusted-types-for";
    assert!(inventory(name, vec!["value.cspTrustedTypesScript"]).valid());
    for values in [
        vec![],
        vec!["value.cspSelf"],
        vec!["value.emptyList"],
        vec!["value.cspTrustedTypesEmpty", "value.cspTrustedTypesOther"],
        vec!["value.cspTrustedTypesEmpty", "value.cspTrustedTypesScript"],
        vec!["value.cspTrustedTypesScript", "value.cspTrustedTypesScript"],
        vec!["value.future"],
        vec!["value.cspUpgrade"],
    ] {
        assert!(!inventory(name, values).valid());
    }
    for other in ["default-src", "sandbox", "upgrade-insecure-requests"] {
        assert!(!inventory(other, vec!["value.cspTrustedTypesScript"]).valid());
    }
    let mut bad = inventory(name, vec!["value.cspTrustedTypesScript"]);
    if let Some(PolicyList::Policies(policies)) = &mut bad.enforced {
        policies[0].host_sources = Some(std::collections::BTreeMap::from([(
            name.to_owned(),
            vec![inventory::HostSource {
                source: "secret.example.test".into(),
                path_omitted: false,
            }],
        )]));
    }
    assert!(!bad.valid());
    let full = ["default-src 'none';script-src 'self';require-trusted-types-for 'script' unknown";
        32]
        .join(",");
    for (input, expected) in [
        (full.clone(), "policies"),
        (full.replacen("'self'", "'self' https:", 1), "limit"),
        (["require-trusted-types-for"; 33].join(","), "limit"),
        (["require-trusted-types-for"; 129].join(";"), "limit"),
        (
            "require-trusted-types-for 'script'; invalid=name".into(),
            "unsupported",
        ),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&input).unwrap(),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("require-trusted-types-for 'script'"),
        );
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert!(settings.csp.as_ref().unwrap().valid());
        let value = serde_json::to_value(settings.csp).unwrap();
        if expected == "policies" {
            assert_eq!(value["enforced"]["policies"].as_array().unwrap().len(), 32);
        } else {
            assert_eq!(value["enforced"], expected);
        }
        assert_eq!(
            value["reportOnly"]["policies"][0]["directives"][name],
            serde_json::json!(["value.cspTrustedTypesScript"])
        );
    }
}
