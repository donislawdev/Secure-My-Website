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
    #[serde(default)]
    unknown: bool,
    #[serde(default)]
    scripts: bool,
    #[serde(default)]
    forms: bool,
    #[serde(default)]
    origin: bool,
    #[serde(default)]
    popups: bool,
    #[serde(default)]
    downloads: bool,
    navigation: Option<String>,
    duplicates: u16,
}

#[test]
fn csp_sandbox_survives_json_and_markdown_with_independent_modes() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../tests/fixtures/csp-sandbox.json")).unwrap();
    assert_eq!(cases.len(), 12);
    for case in cases {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        for name in [
            "content-security-policy",
            "content-security-policy-report-only",
        ] {
            headers.insert(name, HeaderValue::from_str(&case.input).unwrap());
            headers.append(name, HeaderValue::from_static("default-src 'none'"));
        }
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        let inventory = settings.csp.as_ref().unwrap();
        assert!(inventory.valid(), "{}", case.input);
        let value = serde_json::to_value(inventory).unwrap();
        for mode in ["enforced", "reportOnly"] {
            assert_eq!(
                value[mode]["policies"][0]["directives"]["sandbox"],
                serde_json::json!(case.values),
                "{}",
                case.input
            );
            assert_eq!(value[mode]["policies"][0]["otherDirectives"], false);
            assert_eq!(
                value[mode]["policies"][0]["duplicateDirectives"]["sandbox"]
                    .as_u64()
                    .unwrap_or(0),
                u64::from(case.duplicates)
            );
            assert!(
                value[mode]["policies"][0]["hostSources"]
                    .as_object()
                    .unwrap()
                    .is_empty()
            );
            assert!(
                value[mode]["policies"][1]["directives"]
                    .get("sandbox")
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
        assert_eq!(report.findings, reopened.findings);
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
            for mode in ["value.enforcement", "value.reportOnly"] {
                let label = language
                    .text("csp.directive")
                    .replace(
                        "{policy}",
                        &language
                            .text("csp.policy")
                            .replace("{mode}", language.text(mode))
                            .replace("{number}", "1"),
                    )
                    .replace("{name}", "sandbox");
                let text = &rows.iter().find(|(k, _)| k == &label).unwrap().1;
                let mut expected = vec!["csp.sandboxScope".to_owned()];
                if mode == "value.reportOnly" {
                    expected.push("csp.sandboxIgnored".into());
                } else if case.unknown {
                    expected.push("csp.sandboxUnknown".into());
                } else {
                    for (allowed, name) in [
                        (case.scripts, "Scripts"),
                        (case.forms, "Forms"),
                        (case.origin, "Origin"),
                        (case.popups, "Popups"),
                        (case.downloads, "Downloads"),
                    ] {
                        expected.push(format!(
                            "csp.sandbox{name}{}",
                            if allowed { "Exception" } else { "Restricted" }
                        ));
                    }
                    expected.push(format!(
                        "csp.sandboxNavigation.{}",
                        case.navigation.as_ref().unwrap()
                    ));
                }
                for key in expected {
                    assert_ne!(language.text(&key), key);
                    assert!(
                        text.lines().any(|line| line == language.text(&key)),
                        "{}: {key}",
                        case.input
                    );
                    assert!(md.contains(language.text(&key)));
                }
                if mode == "value.reportOnly" || case.unknown {
                    assert!(!text.contains(language.text("csp.sandboxScriptsRestricted")));
                    assert!(!text.contains(language.text("csp.sandboxScriptsException")));
                }
            }
        }
    }
}

#[test]
fn csp_sandbox_import_and_scan_enforce_limits_and_category_kinds() {
    let inventory = |name: &str, values: Vec<&str>| -> CspInventory {
        serde_json::from_value(serde_json::json!({"enforced":{"policies":[{"directives":{name:values},"otherDirectives":false}]}})).unwrap()
    };
    assert!(inventory("sandbox", vec!["value.sandboxScripts"]).valid());
    for (name, values) in [
        ("sandbox", vec!["value.cspSelf"]),
        ("sandbox", vec!["value.emptyList"]),
        (
            "sandbox",
            vec!["value.sandboxScripts", "value.sandboxScripts"],
        ),
        (
            "sandbox",
            vec!["value.sandboxAllRestrictions", "value.sandboxScripts"],
        ),
        ("sandbox", vec!["value.sandboxFuture"]),
        ("script-src", vec!["value.sandboxScripts"]),
    ] {
        assert!(!inventory(name, values).valid());
    }
    let full = ["sandbox allow-forms allow-scripts allow-popups allow-downloads"; 32].join(",");
    for (input, expected) in [
        (full.clone(), "policies"),
        (
            full.replacen("sandbox", "sandbox allow-same-origin", 1),
            "limit",
        ),
        ("sandbox; invalid=name".into(), "unsupported"),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&input).unwrap(),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("sandbox"),
        );
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert!(settings.csp.as_ref().unwrap().valid());
        let json = serde_json::to_value(settings.csp).unwrap();
        if expected == "policies" {
            assert_eq!(json["enforced"]["policies"].as_array().unwrap().len(), 32);
        } else {
            assert_eq!(json["enforced"], expected);
        }
        assert_eq!(
            json["reportOnly"]["policies"][0]["directives"]["sandbox"],
            serde_json::json!(["value.sandboxAllRestrictions"])
        );
    }
}
