use super::{exposure_tests::report, request_notes};
use crate::{
    evidence::SettingFact,
    export::{ReportFormat, render_report},
    import::parse_report,
    text::Language,
};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    methods: Vec<String>,
    headers: Vec<String>,
    method_facts: Vec<String>,
    header_facts: Vec<String>,
    notes: Vec<String>,
}

#[test]
fn cors_request_wildcards_survive_saved_reports_without_implying_browser_access() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/cors-request-notes.json"
    ))
    .unwrap();
    for case in cases {
        let mut headers = HeaderMap::new();
        for (field, values) in [
            ("access-control-allow-methods", &case.methods),
            ("access-control-allow-headers", &case.headers),
        ] {
            for value in values {
                headers.append(field, HeaderValue::from_str(value).unwrap());
            }
        }
        let original = report(&headers, 200, false);
        let facts = &original.settings.as_ref().unwrap().facts;
        for (label, expected) in [
            ("fact.cors.methods", &case.method_facts),
            ("fact.cors.headers", &case.header_facts),
        ] {
            assert_eq!(
                facts
                    .iter()
                    .filter(|f| f.label_key == label)
                    .map(|f| f.value_key)
                    .collect::<Vec<_>>(),
                *expected
            );
        }
        let bytes = render_report(&original, ReportFormat::Json, Language::En).unwrap();
        let reopened = parse_report(&bytes).unwrap();
        assert_eq!(reopened.findings, original.findings);
        assert_eq!(reopened.settings.as_ref().unwrap().facts, *facts);
        for language in [Language::En, Language::Pl] {
            let rows = request_notes::rows(facts, language);
            let expected: Vec<_> = case.notes.iter().map(|key| language.text(key)).collect();
            assert_eq!(
                rows.iter()
                    .map(|(_, value)| value.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            let display = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("cors", language);
            let markdown = String::from_utf8(
                render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "");
            for (label, value) in &rows {
                assert_ne!(language.text(label), *label);
                assert!(display.contains(&(language.text(label).to_owned(), value.clone())));
                assert!(markdown.contains(value));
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
            assert_eq!(
                request_notes::rows(&changed.settings.unwrap().facts, Language::En),
                request_notes::rows(facts, Language::En)
            );
        }
    }
}

#[test]
fn cors_request_wildcards_discard_invalid_partial_and_conflicting_observations() {
    for (field, label) in [
        ("access-control-allow-methods", "fact.cors.methods"),
        ("access-control-allow-headers", "fact.cors.headers"),
    ] {
        let mut headers = HeaderMap::new();
        let boundary = std::iter::repeat_n("*", 64).collect::<Vec<_>>().join(",");
        headers.insert(field, HeaderValue::from_str(&boundary).unwrap());
        let good = report(&headers, 200, false);
        assert!(!request_notes::rows(&good.settings.unwrap().facts, Language::En).is_empty());
        for value in [
            HeaderValue::from_str(&(boundary + ",*")).unwrap(),
            HeaderValue::from_bytes(b"*, bad-\xff").unwrap(),
            HeaderValue::from_static("*, bad value"),
        ] {
            headers.insert(field, value);
            let bad = report(&headers, 200, false);
            let facts = &bad.settings.unwrap().facts;
            assert!(facts.contains(&SettingFact::new(label, "value.unassessed")));
            assert!(request_notes::rows(facts, Language::En).is_empty());
        }
        for value in ["value.unassessed", "value.undeclared", "value.emptyList"] {
            let facts = [
                SettingFact::new(label, "value.wildcard"),
                SettingFact::new(label, value),
            ];
            assert!(request_notes::rows(&facts, Language::En).is_empty());
        }
        headers.insert(field, HeaderValue::from_static("*"));
        for (status, stopped) in [(304, false), (302, true)] {
            assert!(
                request_notes::rows(
                    &report(&headers, status, stopped).settings.unwrap().facts,
                    Language::En
                )
                .is_empty()
            );
        }
    }
    assert!(request_notes::rows(&[], Language::En).is_empty());
}
