use super::*;
use crate::{ObservedSettings, export::ReportFormat, import::parse_report, text::Language};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Case {
    input: String,
    directives: BTreeMap<String, Vec<String>>,
    notes: BTreeMap<String, Vec<String>>,
}

#[test]
fn csp_compilation_keeps_limits_legacy_data_and_modes_separate() {
    let full = ["default-src 'self' 'none' 'unsafe-inline' 'wasm-unsafe-eval'"; 32].join(",");
    for (input, count) in [
        (full.clone(), 32),
        (
            full.replacen("default-src", "default-src 'unsafe-eval'", 1),
            0,
        ),
        ("script-src 'wasm-unsafe-eval'; invalid=name".into(), 0),
        (String::new(), 0),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&input).unwrap(),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("script-src 'unsafe-eval'"),
        );
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert!(settings.csp.as_ref().unwrap().valid());
        let text = settings
            .display_rows("csp", Language::En)
            .into_iter()
            .map(|(_, v)| v)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            text.matches(Language::En.text("csp.evalWasm")).count(),
            count
        );
        assert_eq!(text.matches(Language::En.text("csp.evalBroad")).count(), 1);
    }
    for values in [
        vec!["value.otherExpressions"],
        vec!["value.cspWasmEval", "value.cspWasmEval"],
        vec!["value.cspWasmEvalFuture"],
    ] {
        let inventory: CspInventory = serde_json::from_value(serde_json::json!({"enforced":{"policies":[{"directives":{"script-src":values},"otherDirectives":false}]}})).unwrap();
        assert_eq!(inventory.valid(), values[0] == "value.otherExpressions");
        if inventory.valid() {
            let mut rows = Vec::new();
            inventory.append_rows(&mut rows, Language::En);
            assert!(
                rows.iter()
                    .all(|(_, v)| !v.contains(Language::En.text("csp.evalWasm")))
            );
        }
    }
}

#[test]
fn csp_compilation_notes_follow_the_selected_list_through_saved_reports() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/csp-compilation-notes.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 16);
    let keys = [
        "csp.evalBroad",
        "csp.evalWasm",
        "csp.evalWasmRedundant",
        "csp.evalScope",
        "csp.evalNotSelected",
    ];
    for case in cases {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        for name in [
            "content-security-policy",
            "content-security-policy-report-only",
        ] {
            headers.insert(name, HeaderValue::from_str(&case.input).unwrap());
            headers.append(name, HeaderValue::from_static("script-src 'none'"));
        }
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert_eq!(
            serde_json::to_value(&settings).unwrap()["csp"]["enforced"]["policies"][0]["directives"],
            serde_json::to_value(&case.directives).unwrap(),
            "{}",
            case.input
        );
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
        let json = crate::export::render_report(&report, ReportFormat::Json, Language::En).unwrap();
        let reopened = parse_report(&json).unwrap();
        assert_eq!(report.findings, reopened.findings);
        for language in [Language::En, Language::Pl] {
            let rows = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("csp", language);
            let md = String::from_utf8(
                crate::export::render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "");
            for mode in ["value.enforcement", "value.reportOnly"] {
                let prefix = language
                    .text("csp.policy")
                    .replace("{mode}", language.text(mode))
                    .replace("{number}", "1");
                for name in case.directives.keys() {
                    let label = language
                        .text("csp.directive")
                        .replace("{policy}", &prefix)
                        .replace("{name}", name);
                    let value = &rows.iter().find(|(k, _)| k == &label).unwrap().1;
                    for key in keys {
                        assert_ne!(language.text(key), key);
                        let expected = case
                            .notes
                            .get(name)
                            .is_some_and(|v| v.iter().any(|k| k == key));
                        assert_eq!(
                            value.lines().any(|line| line == language.text(key)),
                            expected,
                            "{}: {name}: {key}",
                            case.input
                        );
                        if expected {
                            assert!(md.contains(language.text(key)));
                        }
                    }
                }
            }
            for key in keys {
                let expected = case
                    .notes
                    .values()
                    .filter(|v| v.iter().any(|k| k == key))
                    .count()
                    * 2;
                assert_eq!(
                    rows.iter()
                        .map(|(_, v)| v.lines().filter(|line| *line == language.text(key)).count())
                        .sum::<usize>(),
                    expected
                );
            }
        }
    }
}
