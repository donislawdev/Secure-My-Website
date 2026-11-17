use super::exposure_tests::report;
use crate::{
    CorsRequestLists, CorsTokenList,
    export::{ReportFormat, render_report},
    import::parse_report,
    text::Language,
};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};

#[test]
fn cors_request_lists_preserve_names_across_json_markdown_and_statuses() {
    #[derive(Deserialize)]
    struct Case {
        methods: Vec<String>,
        headers: Vec<String>,
        expected: Value,
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/cors-request-lists.json"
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
        headers.insert("x-custom", HeaderValue::from_static("private-value-canary"));
        for status in [200, 204, 401, 500] {
            let r = report(&headers, status, false);
            let encoded = render_report(&r, ReportFormat::Json, Language::En).unwrap();
            assert!(!String::from_utf8_lossy(&encoded).contains("private-value-canary"));
            let value: Value = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(value["settings"]["corsRequests"], case.expected);
            let reopened = parse_report(&encoded).unwrap();
            let settings = reopened.settings.as_ref().unwrap();
            assert!(
                settings
                    .facts
                    .iter()
                    .all(|f| !matches!(f.label_key, "fact.cors.methods" | "fact.cors.headers"))
            );
            assert_eq!(reopened.findings, r.findings);
            for language in [Language::En, Language::Pl] {
                let markdown = String::from_utf8(
                    render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
                )
                .unwrap()
                .replace('\\', "")
                .replace("&amp;", "&");
                for (key, text) in settings.cors_requests.as_ref().unwrap().rows(language) {
                    assert!(
                        settings
                            .display_rows("cors", language)
                            .contains(&(language.text(key).to_owned(), text.clone()))
                    );
                    assert!(markdown.contains(&text), "{key}");
                }
            }
        }
        for (status, stopped) in [(304, false), (302, true)] {
            assert!(
                report(&headers, status, stopped)
                    .settings
                    .unwrap()
                    .cors_requests
                    .is_none()
            );
        }
    }
}

#[test]
fn cors_request_lists_bound_capture_and_reject_invalid_imports() {
    let names: Vec<_> = (0..64)
        .map(|i| format!("x{i:02}{}", "a".repeat(29)))
        .collect();
    for field in [
        "access-control-allow-methods",
        "access-control-allow-headers",
    ] {
        for (value, expected) in [
            (
                HeaderValue::from_str(&names.join(",")).unwrap(),
                CorsTokenList::Names(names.clone()),
            ),
            (
                HeaderValue::from_str(&(names.join(",") + "a")).unwrap(),
                CorsTokenList::Limited,
            ),
            (
                HeaderValue::from_str(&["*"; 65].join(",")).unwrap(),
                CorsTokenList::Limited,
            ),
            (
                HeaderValue::from_bytes(b"*, bad-\xff").unwrap(),
                CorsTokenList::Invalid,
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(field, value);
            let actual = report(&headers, 200, false)
                .settings
                .unwrap()
                .cors_requests
                .unwrap();
            assert_eq!(
                if field.ends_with("methods") {
                    actual.methods
                } else {
                    actual.headers
                },
                expected
            );
        }
    }
    let mut value = serde_json::to_value(report(&HeaderMap::new(), 200, false)).unwrap();
    let good =
        json!({"methods":{"names":["GET","get"]},"headers":{"names":["authorization","x-custom"]}});
    value["settings"]["corsRequests"] = good.clone();
    assert!(parse_report(&serde_json::to_vec(&value).unwrap()).is_ok());
    for invalid in [
        json!("bad"),
        json!({}),
        json!([]),
        json!({"names":null}),
        json!({"names":[1]}),
        json!({"names":[""]}),
        json!({"names":["a b"]}),
        json!({"names":["a\n"]}),
        json!({"names":["\u{e9}"]}),
        json!({"names":["a","a"]}),
        json!({"names":["a".repeat(2049)]}),
        json!({"names":(0..65).map(|i|format!("x{i}")).collect::<Vec<_>>()}),
    ] {
        for side in ["methods", "headers"] {
            let mut bad = value.clone();
            bad["settings"]["corsRequests"][side] = invalid.clone();
            assert!(parse_report(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }
    for invalid in [
        json!({"methods":"missing"}),
        json!({"headers":"missing"}),
        json!({"methods":"missing","headers":{"names":["X-Custom"]}}),
    ] {
        let mut bad = value.clone();
        bad["settings"]["corsRequests"] = invalid;
        assert!(parse_report(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    for label in ["fact.cors.methods", "fact.cors.headers"] {
        let mut bad = value.clone();
        bad["settings"]["facts"] = json!([{"labelKey":label,"valueKey":"value.wildcard"}]);
        assert!(parse_report(&serde_json::to_vec(&bad).unwrap()).is_err());
        bad["settings"]
            .as_object_mut()
            .unwrap()
            .remove("corsRequests");
        assert!(parse_report(&serde_json::to_vec(&bad).unwrap()).is_ok());
    }
    let boundary = CorsRequestLists {
        methods: CorsTokenList::Names(names.clone()),
        headers: CorsTokenList::Names(names),
    };
    value["settings"]["corsRequests"] = serde_json::to_value(boundary).unwrap();
    assert!(parse_report(&serde_json::to_vec(&value).unwrap()).is_ok());
    for lists in [None, Some(Value::Null)] {
        if let Some(lists) = lists {
            value["settings"]["corsRequests"] = lists;
        } else {
            value["settings"]
                .as_object_mut()
                .unwrap()
                .remove("corsRequests");
        }
        assert!(
            parse_report(&serde_json::to_vec(&value).unwrap())
                .unwrap()
                .settings
                .unwrap()
                .cors_requests
                .is_none()
        );
    }
}
