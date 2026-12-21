use super::*;
use crate::{
    ObservedSettings,
    export::ReportFormat,
    test_support::{audited, parse_report, render_report},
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

/// The notes each language shows for a case, with how often: once per mode, or never.
fn expected_notes(case: &Case) -> [(&str, usize); 7] {
    let has = |key: &str| case.values.iter().any(|value| value == key);
    let in_both_modes = |shown: bool| if shown { 2 } else { 0 };
    let default = has("value.cspPolicyWildcard") || case.names.iter().any(|n| n == "default");
    let duplicates = if has("value.cspPolicyDuplicates") {
        "csp.policyDuplicates"
    } else {
        "csp.policyUnique"
    };
    [
        (case.summary.as_str(), 2),
        ("csp.policyReportOnly", 1),
        (
            "csp.policyNoneMixed",
            in_both_modes(has("value.cspPolicyNone") && case.values.len() > 1),
        ),
        ("csp.policyDefault", in_both_modes(default)),
        ("csp.policyScope", 2),
        (
            "csp.policyOther",
            in_both_modes(has("value.cspPolicyOther")),
        ),
        (duplicates, 2),
    ]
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
        let r = audited(settings, &headers);
        let json = render_report(&r, ReportFormat::Json, Language::En).unwrap();
        assert!(!String::from_utf8_lossy(&json).contains("secret"));
        let reopened = parse_report(&json).unwrap();
        assert_eq!(reopened.findings, r.findings);
        for language in [Language::En, Language::Pl] {
            let rows = reopened.settings.display_rows("csp", language);
            let rows_with = |line: &str| {
                rows.iter()
                    .filter(|(_, text)| text.lines().any(|shown| shown == line))
                    .count()
            };
            let md = String::from_utf8(
                render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "");
            for (key, count) in expected_notes(&c) {
                let note = language.text(key);
                assert_ne!(note, key);
                assert_eq!(rows_with(note), count, "{}: {key}", c.input);
                assert_eq!(md.matches(note).count(), count, "{}: {key}", c.input);
            }
            for name in &c.names {
                let expected = language.text("csp.policyName").replace("{name}", name);
                assert_eq!(rows_with(&expected), 2);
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
    let valid_json = serde_json::json!({"enforced":{"policies":[{"directives":{"trusted-types":["value.cspPolicyNames"]},"otherDirectives":false,"hostSources":{},"duplicateDirectives":{},"trustedTypesPolicyNames":["App","app"]}]}});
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
