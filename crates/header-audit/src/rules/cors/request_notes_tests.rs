use super::exposure_tests::report;
use crate::{
    export::ReportFormat,
    test_support::{parse_report, render_report},
    text::Language,
};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;

/// Shared with the desktop tests, which start from `lists`.
#[derive(Deserialize)]
struct Case {
    methods: Vec<String>,
    headers: Vec<String>,
    lists: serde_json::Value,
    notes: Vec<String>,
}

fn headers_of(case: &Case) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (field, values) in [
        ("access-control-allow-methods", &case.methods),
        ("access-control-allow-headers", &case.headers),
    ] {
        for value in values {
            headers.append(field, HeaderValue::from_str(value).unwrap());
        }
    }
    headers
}

#[test]
fn cors_request_wildcards_survive_saved_reports_without_implying_browser_access() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/cors-request-notes.json"
    ))
    .unwrap();
    for case in cases {
        let mut headers = headers_of(&case);
        let audit = report(&headers, 200, false);
        let lists = audit.settings.cors_requests.as_ref().unwrap();
        assert_eq!(serde_json::to_value(lists).unwrap(), case.lists);
        let bytes = render_report(&audit, ReportFormat::Json, Language::En).unwrap();
        let reopened = parse_report(&bytes).unwrap();
        assert_eq!(reopened.settings.cors_requests.as_ref(), Some(lists));
        for language in [Language::En, Language::Pl] {
            let expected: Vec<_> = case.notes.iter().map(|key| language.text(key)).collect();
            let notes = lists.notes(language);
            assert_eq!(
                notes.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>(),
                expected
            );
            let display = reopened.settings.display_rows("cors", language);
            let markdown = String::from_utf8(
                render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "");
            for (label, value) in notes.iter().chain([&(
                "cors.requestScope",
                language.text("cors.requestScopeNote").to_owned(),
            )]) {
                assert_ne!(language.text(label), *label);
                assert!(display.contains(&(language.text(label).to_owned(), value.clone())));
                assert!(markdown.contains(value.as_str()));
            }
        }
        // Allow-Origin and Allow-Credentials never identify the browser mode.
        for credentials in ["true", "false", "True"] {
            headers.insert("access-control-allow-origin", HeaderValue::from_static("*"));
            headers.insert(
                "access-control-allow-credentials",
                HeaderValue::from_static(credentials),
            );
            let changed = report(&headers, 200, false);
            assert_eq!(changed.settings.cors_requests.as_ref(), Some(lists));
        }
    }
}

#[test]
fn cors_request_wildcards_discard_invalid_and_partial_lists() {
    for field in [
        "access-control-allow-methods",
        "access-control-allow-headers",
    ] {
        let wildcard_note = |headers: &HeaderMap| {
            report(headers, 200, false)
                .settings
                .cors_requests
                .unwrap()
                .notes(Language::En)
                .iter()
                .any(|(k, _)| k.ends_with("Wildcard"))
        };
        let mut headers = HeaderMap::new();
        let boundary = std::iter::repeat_n("*", 64).collect::<Vec<_>>().join(",");
        headers.insert(field, HeaderValue::from_str(&boundary).unwrap());
        assert!(wildcard_note(&headers));
        for value in [
            HeaderValue::from_str(&(boundary + ",*")).unwrap(),
            HeaderValue::from_bytes(b"*, bad-\xff").unwrap(),
            HeaderValue::from_static("*, bad value"),
        ] {
            headers.insert(field, value);
            assert!(!wildcard_note(&headers));
        }
        headers.insert(field, HeaderValue::from_static("*"));
        for (status, stopped) in [(304, false), (302, true)] {
            assert!(
                report(&headers, status, stopped)
                    .settings
                    .cors_requests
                    .is_none()
            );
        }
    }
}
