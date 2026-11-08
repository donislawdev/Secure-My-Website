use super::*;
use crate::{
    ObservedSettings, Report,
    export::{ReportFormat, render_report},
    import::parse_report,
    text::Language,
};
use reqwest::{Url, header::HeaderValue};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Case {
    input: String,
    directives: BTreeMap<String, Vec<String>>,
    notes: BTreeMap<String, Vec<String>>,
    attributes: Vec<String>,
}

#[test]
fn csp_inline_notes_follow_selected_lists_through_json_and_markdown() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/csp-inline-notes.json"
    ))
    .unwrap();
    for case in cases {
        let mut headers = HeaderMap::from_iter([(
            "content-type".parse().unwrap(),
            HeaderValue::from_static("text/html"),
        )]);
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&case.input).unwrap(),
        );
        headers.append(
            "content-security-policy",
            HeaderValue::from_static("script-src 'unsafe-inline'"),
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
        let report = Report {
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
                &Url::parse("https://example.test").unwrap(),
                200,
                &headers,
                false,
            )
            .unwrap(),
        };
        let bytes = render_report(&report, ReportFormat::Json, Language::En).unwrap();
        assert!(
            !std::str::from_utf8(&bytes)
                .unwrap()
                .contains("private-canary")
        );
        let reopened = parse_report(&bytes).unwrap();
        assert_eq!(report.findings, reopened.findings);
        for lang in [Language::En, Language::Pl] {
            let rows = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("csp", lang);
            let template = lang.text("csp.inlineOverride");
            assert_ne!(template, "csp.inlineOverride");
            let prefix = template.split("{contexts}").next().unwrap();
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
                    assert_eq!(
                        value.lines().any(|line| line.starts_with(prefix)),
                        case.notes.contains_key(name),
                        "{}: {name}",
                        case.input
                    );
                    if let Some(contexts) = case.notes.get(name) {
                        let expected = template.replace(
                            "{contexts}",
                            &contexts
                                .iter()
                                .map(|k| lang.text(k))
                                .collect::<Vec<_>>()
                                .join(", "),
                        );
                        assert!(
                            value.lines().any(|line| line == expected),
                            "{}: {name}",
                            case.input
                        );
                    }
                    assert_eq!(
                        value
                            .lines()
                            .any(|line| line == lang.text("csp.inlineAttributes")),
                        case.attributes.contains(name),
                        "{}: {name}",
                        case.input
                    );
                }
            }
            let expected_count = case.notes.len() * 2;
            assert_eq!(
                rows.iter()
                    .filter(|(_, v)| v.lines().any(|line| line.starts_with(prefix)))
                    .count(),
                expected_count
            );
            let md = render_report(&report, ReportFormat::Markdown, lang).unwrap();
            let md = std::str::from_utf8(&md).unwrap().replace('\\', "");
            assert_eq!(md.matches(prefix).count(), expected_count);
            assert_eq!(
                md.matches(lang.text("csp.inlineAttributes")).count(),
                case.attributes.len() * 2
            );
        }
    }
}

#[test]
fn csp_inline_notes_do_not_cross_policies_modes_or_unreadable_input() {
    for input in [
        "script-src 'unsafe-inline', script-src 'nonce-a'".to_owned(),
        "script-src 'unsafe-inline' 'nonce-a'; invalid=name".to_owned(),
        format!("script-src 'unsafe-inline' 'nonce-a'{}", ";".repeat(128)),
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
        let prefix = Language::En
            .text("csp.inlineOverride")
            .split("{contexts}")
            .next()
            .unwrap();
        assert!(
            !settings
                .display_rows("csp", Language::En)
                .iter()
                .any(|(_, v)| v.contains(prefix)),
            "{input}"
        );
    }
}
