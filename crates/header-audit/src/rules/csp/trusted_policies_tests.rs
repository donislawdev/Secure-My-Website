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
    names: Vec<String>,
    duplicates: u16,
    summary: String,
}

#[test]
fn csp_trusted_policies_survive_saved_reports_with_case_sensitive_names_and_independent_modes() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/csp-trusted-policies.json"
    ))
    .unwrap();
    for c in cases {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        for mode in [
            "content-security-policy",
            "content-security-policy-report-only",
        ] {
            headers.insert(
                mode,
                HeaderValue::from_str(&format!("{}, default-src 'none'", c.input)).unwrap(),
            );
        }
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert!(settings.csp.as_ref().unwrap().valid());
        let value = serde_json::to_value(&settings.csp).unwrap();
        for mode in ["enforced", "reportOnly"] {
            let p = &value[mode]["policies"][0];
            assert_eq!(
                p["directives"]["trusted-types"],
                serde_json::json!(c.values),
                "{}",
                c.input
            );
            assert_eq!(
                p["trustedTypesPolicyNames"],
                if c.names.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::json!(c.names)
                }
            );
            assert_eq!(p["otherDirectives"], false);
            assert!(p["hostSources"].as_object().unwrap().is_empty());
            assert_eq!(
                p["duplicateDirectives"]["trusted-types"]
                    .as_u64()
                    .unwrap_or(0),
                u64::from(c.duplicates)
            );
            assert!(
                value[mode]["policies"][1]["directives"]
                    .get("trusted-types")
                    .is_none()
            );
        }
        let r = crate::Report {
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
        let json = render_report(&r, ReportFormat::Json, Language::En).unwrap();
        assert!(!String::from_utf8_lossy(&json).contains("secret"));
        let reopened = parse_report(&json).unwrap();
        assert_eq!(reopened.findings, r.findings);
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
            let wildcard = c.values.iter().any(|v| v == "value.cspPolicyWildcard");
            for (key, count) in [
                (c.summary.as_str(), 2),
                ("csp.policyReportOnly", 1),
                (
                    "csp.policyNoneMixed",
                    if c.values.iter().any(|v| v == "value.cspPolicyNone") && c.values.len() > 1 {
                        2
                    } else {
                        0
                    },
                ),
                (
                    "csp.policyDefault",
                    if wildcard || c.names.iter().any(|n| n == "default") {
                        2
                    } else {
                        0
                    },
                ),
                ("csp.policyScope", 2),
                (
                    "csp.policyOther",
                    if c.values.iter().any(|v| v == "value.cspPolicyOther") {
                        2
                    } else {
                        0
                    },
                ),
                (
                    if c.values.iter().any(|v| v == "value.cspPolicyDuplicates") {
                        "csp.policyDuplicates"
                    } else {
                        "csp.policyUnique"
                    },
                    2,
                ),
            ] {
                assert_ne!(language.text(key), key);
                assert_eq!(
                    rows.iter()
                        .filter(|(_, text)| text.lines().any(|line| line == language.text(key)))
                        .count(),
                    count,
                    "{}: {key}",
                    c.input
                );
                assert_eq!(
                    md.matches(language.text(key)).count(),
                    count,
                    "{}: {key}",
                    c.input
                );
            }
            for name in &c.names {
                let expected = language.text("csp.policyName").replace("{name}", name);
                assert_eq!(
                    rows.iter()
                        .filter(|(_, text)| text.lines().any(|line| line == expected))
                        .count(),
                    2
                );
                assert!(md.contains(&expected));
            }
            assert!(!md.contains(language.text("csp.noneMixed")));
        }
    }
}

#[test]
fn csp_trusted_policy_names_are_bounded_before_copying_and_invalid_imports_are_rejected() {
    let full = format!("trusted-types {} {}", "a".repeat(32), "B".repeat(32));
    let header = [full.as_str(); 32].join(",");
    for (input, expected) in [
        (header.clone(), "policies"),
        ("trusted-types \"secret\"".into(), "unsupported"),
        (
            ["trusted-types a B"; 32].join(",").replacen(
                "trusted-types ",
                "trusted-types extra ",
                1,
            ),
            "limit",
        ),
        (
            header.replacen("trusted-types ", "trusted-types extra ", 1),
            "limit",
        ),
        (
            header.replacen("trusted-types a", "trusted-types aa", 1),
            "limit",
        ),
        (format!("trusted-types {}", "a".repeat(2049)), "limit"),
        (["trusted-types"; 33].join(","), "limit"),
        (["trusted-types"; 129].join(";"), "limit"),
        ("trusted-types App; invalid=name".into(), "unsupported"),
    ] {
        let mut h = HeaderMap::new();
        h.insert(
            "content-security-policy",
            HeaderValue::from_str(&input).unwrap(),
        );
        h.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("trusted-types Report"),
        );
        let mut s = ObservedSettings::default();
        let _ = inspect(&h, &mut s);
        assert!(s.csp.as_ref().unwrap().valid());
        let value = serde_json::to_value(s.csp).unwrap();
        if expected == "policies" {
            assert_eq!(value["enforced"]["policies"].as_array().unwrap().len(), 32);
        } else {
            assert_eq!(value["enforced"], expected);
        }
        assert_eq!(
            value["reportOnly"]["policies"][0]["trustedTypesPolicyNames"],
            serde_json::json!(["Report"])
        );
    }
    let valid_json = serde_json::json!({"enforced":{"policies":[{"directives":{"trusted-types":["value.cspPolicyNames"]},"otherDirectives":false,"trustedTypesPolicyNames":["App","app"]}]}});
    let good: CspInventory = serde_json::from_value(valid_json.clone()).unwrap();
    assert!(good.valid());
    for names in [
        serde_json::json!([]),
        serde_json::json!(null),
        serde_json::json!(["App", "App"]),
        serde_json::json!(["x y"]),
        serde_json::json!(["<script>"]),
        serde_json::json!(["\u{e9}"]),
        serde_json::json!(["*"]),
    ] {
        let mut bad = valid_json.clone();
        bad["enforced"]["policies"][0]["trustedTypesPolicyNames"] = names;
        assert!(!serde_json::from_value::<CspInventory>(bad).is_ok_and(|v| v.valid()));
    }
    for values in [
        serde_json::json!([]),
        serde_json::json!(["value.cspPolicyWildcard"]),
        serde_json::json!(["value.cspSelf"]),
        serde_json::json!(["value.cspPolicyNames", "value.cspPolicyNames"]),
        serde_json::json!(["value.cspPolicyEmpty", "value.cspPolicyNames"]),
    ] {
        let mut bad = valid_json.clone();
        bad["enforced"]["policies"][0]["directives"]["trusted-types"] = values;
        assert!(!serde_json::from_value::<CspInventory>(bad).unwrap().valid());
    }
    let mut missing = valid_json.clone();
    missing["enforced"]["policies"][0]
        .as_object_mut()
        .unwrap()
        .remove("trustedTypesPolicyNames");
    assert!(
        !serde_json::from_value::<CspInventory>(missing)
            .unwrap()
            .valid()
    );
    let mut unrelated = valid_json.clone();
    unrelated["enforced"]["policies"][0]["directives"] =
        serde_json::json!({"default-src":["value.cspNone"]});
    assert!(
        !serde_json::from_value::<CspInventory>(unrelated)
            .unwrap()
            .valid()
    );
}
