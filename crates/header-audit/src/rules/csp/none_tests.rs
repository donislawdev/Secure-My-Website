use super::*;
use crate::{
    ObservedSettings, Report,
    export::{ReportFormat, render_report},
    import::parse_report,
    text::Language,
};
use reqwest::{Url, header::HeaderValue};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    input: String,
    values: Vec<String>,
    note: Option<String>,
}

fn settings(enforced: &str, report_only: &str) -> ObservedSettings {
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-security-policy",
        HeaderValue::from_str(enforced).unwrap(),
    );
    headers.insert(
        "content-security-policy-report-only",
        HeaderValue::from_str(report_only).unwrap(),
    );
    let mut settings = ObservedSettings::default();
    let _ = inspect(&headers, &mut settings);
    assert!(settings.csp.as_ref().unwrap().valid());
    settings
}

#[test]
fn csp_none_notes_survive_parsing_reopening_and_markdown_without_claiming_permissions() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../tests/fixtures/csp-none-notes.json")).unwrap();
    let mut headers = HeaderMap::from_iter([(
        "content-type".parse().unwrap(),
        HeaderValue::from_static("text/html"),
    )]);
    for case in cases {
        let policy = format!("script-src {}; img-src 'none'", case.input);
        let enforced = format!("{policy}, script-src 'none'");
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&enforced).unwrap(),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_str(&policy).unwrap(),
        );
        let observed = settings(&enforced, &policy);
        let data = serde_json::to_value(&observed).unwrap();
        assert_eq!(
            data["csp"]["enforced"]["policies"][0]["directives"]["script-src"],
            serde_json::json!(case.values)
        );
        let report = Report {
            settings: Some(observed),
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
        assert_eq!(reopened.findings, report.findings);
        for language in [Language::En, Language::Pl] {
            let rows = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("csp", language);
            for key in ["csp.noneMixed", "csp.noneUnrecognized"] {
                let text = language.text(key);
                assert_ne!(text, key);
                // One matching directive in each mode, never its neighbor or another policy.
                assert_eq!(
                    rows.iter()
                        .filter(|(_, value)| value.contains(text))
                        .count(),
                    if case.note.as_deref() == Some(key) {
                        2
                    } else {
                        0
                    },
                    "{}: {key}",
                    case.input
                );
                let md = render_report(&report, ReportFormat::Markdown, language).unwrap();
                let md = std::str::from_utf8(&md).unwrap().replace('\\', "");
                assert_eq!(
                    md.matches(text).count(),
                    if case.note.as_deref() == Some(key) {
                        2
                    } else {
                        0
                    }
                );
            }
        }
    }
}

#[test]
fn csp_none_notes_respect_first_declarations_and_unreadable_inventory() {
    for name in DIRECTIVES {
        for (input, count) in [
            (format!("{name} 'none'; {name} 'none' *"), 0),
            (format!("{name}; {name} 'none' *"), 0),
            (format!("{name} 'none' *; {name} 'none'"), 1),
            (format!("{name} 'none', {name} *"), 0),
            (format!("{name} 'none' 'none'"), 0),
        ] {
            let rows = settings(&input, "").display_rows("csp", Language::En);
            assert_eq!(
                rows.iter()
                    .filter(|(_, value)| value.contains(Language::En.text("csp.noneMixed")))
                    .count(),
                if matches!(
                    name,
                    "sandbox"
                        | "upgrade-insecure-requests"
                        | "require-trusted-types-for"
                        | "trusted-types"
                ) {
                    0
                } else {
                    count
                },
                "{input}"
            );
        }
    }
    for input in [
        "script-src 'none' *; invalid=name".to_owned(),
        format!("script-src 'none' *{}", ";".repeat(128)),
        String::new(),
    ] {
        let rows = settings(&input, "script-src 'none'").display_rows("csp", Language::En);
        assert!(
            !rows
                .iter()
                .any(|(_, value)| value.contains(Language::En.text("csp.noneMixed")))
        );
    }
}
