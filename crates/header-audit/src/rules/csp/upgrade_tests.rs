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
    value: String,
    duplicates: u16,
}

#[test]
fn csp_upgrade_survives_json_and_markdown_without_copying_arguments() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../tests/fixtures/csp-upgrade.json")).unwrap();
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
        let inventory = settings.csp.as_ref().unwrap();
        assert!(inventory.valid());
        let value = serde_json::to_value(inventory).unwrap();
        for mode in ["enforced", "reportOnly"] {
            let policy = &value[mode]["policies"][0];
            assert_eq!(
                policy["directives"]["upgrade-insecure-requests"],
                serde_json::json!([case.value]),
                "{}",
                case.input
            );
            assert_eq!(policy["otherDirectives"], false);
            assert!(policy["hostSources"].as_object().unwrap().is_empty());
            assert_eq!(
                policy["duplicateDirectives"]["upgrade-insecure-requests"]
                    .as_u64()
                    .unwrap_or(0),
                u64::from(case.duplicates)
            );
            assert!(
                value[mode]["policies"][1]["directives"]
                    .get("upgrade-insecure-requests")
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
                (
                    "csp.upgradeRequested",
                    usize::from(case.value == "value.cspUpgrade"),
                ),
                (
                    "csp.upgradeReview",
                    usize::from(case.value == "value.cspUpgradeArguments"),
                ),
                ("csp.upgradeIgnored", 1),
                (
                    "csp.upgradeArguments",
                    if case.value == "value.cspUpgradeArguments" {
                        2
                    } else {
                        0
                    },
                ),
                ("csp.upgradeTransport", 1),
                ("csp.upgradeFailure", 1),
                ("csp.upgradeHsts", 2),
                ("csp.upgradeScope", 2),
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
fn csp_upgrade_keeps_import_categories_and_limits_separate() {
    let inventory = |name: &str, values: Vec<&str>| -> CspInventory {
        serde_json::from_value(serde_json::json!({"enforced":{"policies":[{"directives":{name:values},"otherDirectives":false}]}})).unwrap()
    };
    assert!(inventory("upgrade-insecure-requests", vec!["value.cspUpgrade"]).valid());
    for values in [
        vec![],
        vec!["value.cspSelf"],
        vec!["value.emptyList"],
        vec!["value.cspUpgrade", "value.cspUpgradeArguments"],
        vec!["value.cspUpgrade", "value.cspUpgrade"],
        vec!["value.future"],
    ] {
        assert!(!inventory("upgrade-insecure-requests", values).valid());
    }
    for name in ["default-src", "sandbox"] {
        assert!(!inventory(name, vec!["value.cspUpgrade"]).valid());
    }
    let full = ["default-src 'none';script-src 'self';object-src 'none';upgrade-insecure-requests";
        32]
        .join(",");
    for (input, expected) in [
        (full.clone(), "policies"),
        (full.replacen("'self'", "'self' https:", 1), "limit"),
        (format!("{full};upgrade-insecure-requests"), "limit"),
        (["upgrade-insecure-requests"; 33].join(","), "limit"),
        (
            "upgrade-insecure-requests; invalid=name".into(),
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
            HeaderValue::from_static("upgrade-insecure-requests"),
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
            value["reportOnly"]["policies"][0]["directives"]["upgrade-insecure-requests"],
            serde_json::json!(["value.cspUpgrade"])
        );
    }
}
