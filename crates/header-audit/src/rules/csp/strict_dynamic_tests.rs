use super::*;
use crate::{ObservedSettings, export::ReportFormat, import::parse_report, text::Language};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use std::collections::BTreeMap;

const NOTES: [&str; 4] = [
    "csp.strictDynamicScripts",
    "csp.strictDynamicTrust",
    "csp.strictDynamicNoSeed",
    "csp.strictDynamicHandlers",
];

#[derive(Deserialize)]
struct Case {
    input: String,
    directives: BTreeMap<String, Vec<String>>,
    notes: BTreeMap<String, Vec<String>>,
}

#[test]
fn csp_strict_dynamic_notes_follow_selected_lists_through_saved_reports() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/csp-strict-dynamic-notes.json"
    ))
    .unwrap();
    for case in cases {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&case.input).unwrap(),
        );
        headers.append(
            "content-security-policy",
            HeaderValue::from_static("script-src 'nonce-a'"),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_str(&case.input).unwrap(),
        );
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert!(settings.csp.as_ref().unwrap().valid());
        let data = serde_json::to_value(&settings).unwrap();
        assert_eq!(
            data["csp"]["enforced"]["policies"][0]["directives"],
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
        assert!(
            !std::str::from_utf8(&json)
                .unwrap()
                .contains("private-canary")
        );
        let reopened = parse_report(&json).unwrap();
        assert_eq!(report.findings, reopened.findings);
        for lang in [Language::En, Language::Pl] {
            let rows = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("csp", lang);
            for mode in ["value.enforcement", "value.reportOnly"] {
                let policy = lang
                    .text("csp.policy")
                    .replace("{mode}", lang.text(mode))
                    .replace("{number}", "1");
                for name in case.directives.keys() {
                    let label = lang
                        .text("csp.directive")
                        .replace("{policy}", &policy)
                        .replace("{name}", name);
                    let value = &rows.iter().find(|(key, _)| key == &label).unwrap().1;
                    for key in NOTES {
                        assert_ne!(lang.text(key), key);
                        assert_eq!(
                            value.lines().filter(|line| *line == lang.text(key)).count(),
                            usize::from(
                                case.notes
                                    .get(name)
                                    .is_some_and(|keys| keys.iter().any(|k| k == key))
                            ),
                            "{}: {name}: {key}",
                            case.input
                        );
                    }
                }
            }
            let md = crate::export::render_report(&reopened, ReportFormat::Markdown, lang).unwrap();
            let md = std::str::from_utf8(&md).unwrap().replace('\\', "");
            for key in NOTES {
                let expected = case
                    .notes
                    .values()
                    .filter(|keys| keys.iter().any(|k| k == key))
                    .count()
                    * 2;
                assert_eq!(
                    rows.iter()
                        .map(|(_, value)| value.matches(lang.text(key)).count())
                        .sum::<usize>(),
                    expected
                );
                assert_eq!(md.matches(lang.text(key)).count(), expected);
            }
        }
    }
}

#[test]
fn csp_strict_dynamic_notes_do_not_infer_from_unreadable_input() {
    for input in [
        "script-src 'strict-dynamic'; invalid=name".to_owned(),
        format!("script-src 'strict-dynamic'{}", ";".repeat(128)),
        String::new(),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&input).unwrap(),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("script-src 'nonce-a'"),
        );
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        for (_, value) in settings.display_rows("csp", Language::En) {
            for key in NOTES {
                assert!(!value.contains(Language::En.text(key)), "{input}");
            }
        }
    }
}
