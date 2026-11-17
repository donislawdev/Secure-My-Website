use super::exposure_tests::report;
use crate::{
    CorsMaxAge,
    export::{ReportFormat, render_report},
    import::parse_report,
    text::Language,
};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};

#[test]
fn cors_max_age_preserves_declarations_across_json_text_and_markdown() {
    #[derive(Deserialize)]
    struct Case {
        fields: Vec<String>,
        expected: Value,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../tests/fixtures/cors-max-age.json")).unwrap();
    for case in cases {
        let mut headers = HeaderMap::new();
        for value in case.fields {
            headers.append(
                "access-control-max-age",
                HeaderValue::from_str(&value).unwrap(),
            );
        }
        let r = report(&headers, 200, false);
        assert_eq!(r.findings[7].detail_key, "detail.corsMissing");
        let encoded = render_report(&r, ReportFormat::Json, Language::En).unwrap();
        assert!(!String::from_utf8_lossy(&encoded).contains("secret"));
        let value: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["settings"]["corsMaxAge"], case.expected);
        let reopened = parse_report(&encoded).unwrap();
        assert_eq!(reopened.findings, r.findings);
        let settings = reopened.settings.as_ref().unwrap();
        let age = settings.cors_max_age.as_ref().unwrap();
        for language in [Language::En, Language::Pl] {
            let rows = settings.display_rows("cors", language);
            let text = String::from_utf8(
                render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "")
            .replace("&#39;", "'");
            for (key, value) in age.rows(language) {
                assert_ne!(language.text(key), key);
                assert!(rows.contains(&(language.text(key).to_owned(), value.clone())));
                assert!(text.contains(&value), "missing {key}: {value}");
            }
            assert!(text.contains(language.text("cors.maxAgeScope")));
            assert_eq!(
                text.contains(language.text("cors.maxAgeZeroNote")),
                matches!(age, CorsMaxAge::Seconds(v) if v == "0")
            );
        }
    }
}

#[test]
fn cors_max_age_handles_long_values_and_response_scope_without_guessing() {
    for (value, expected) in [
        ("0".repeat(10_000), CorsMaxAge::Seconds("0".into())),
        (
            format!("{}123", "0".repeat(10_000)),
            CorsMaxAge::Seconds("123".into()),
        ),
        ("9".repeat(10_000), CorsMaxAge::ExceedsRange),
        (format!("{}x", "9".repeat(10_000)), CorsMaxAge::Invalid),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            "access-control-max-age",
            HeaderValue::from_str(&value).unwrap(),
        );
        assert_eq!(
            report(&headers, 200, false).settings.unwrap().cors_max_age,
            Some(expected)
        );
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        "access-control-max-age",
        HeaderValue::from_bytes(&[0xff]).unwrap(),
    );
    assert_eq!(
        report(&headers, 200, false).settings.unwrap().cors_max_age,
        Some(CorsMaxAge::Invalid)
    );
    headers.insert("access-control-max-age", HeaderValue::from_static("600"));
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    for (status, stopped) in [(200, false), (401, false), (403, false), (500, false)] {
        assert_eq!(
            report(&headers, status, stopped)
                .settings
                .unwrap()
                .cors_max_age,
            Some(CorsMaxAge::Seconds("600".into()))
        );
    }
    for (status, stopped) in [(304, false), (302, true)] {
        assert!(
            report(&headers, status, stopped)
                .settings
                .unwrap()
                .cors_max_age
                .is_none()
        );
    }
}

#[test]
fn cors_max_age_import_rejects_misleading_numbers_and_preserves_unknown_observations() {
    let mut value = serde_json::to_value(report(&HeaderMap::new(), 200, false)).unwrap();
    for bad in [
        json!("unknown"),
        json!(600),
        json!([]),
        json!({}),
        json!({"seconds":600}),
        json!({"seconds":null}),
    ]
    .into_iter()
    .chain(
        [
            "",
            "-1",
            "+1",
            "01",
            "1.0",
            "1e3",
            "1 ",
            "1\n",
            "18446744073709551616",
        ]
        .into_iter()
        .map(|v| json!({"seconds":v})),
    ) {
        value["settings"]["corsMaxAge"] = bad;
        assert!(parse_report(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    for seconds in ["0", "18446744073709551615"] {
        value["settings"]["corsMaxAge"] = json!({"seconds":seconds});
        assert!(parse_report(&serde_json::to_vec(&value).unwrap()).is_ok());
    }
    for omit in [false, true] {
        value["settings"]["corsMaxAge"] = Value::Null;
        if omit {
            value["settings"]
                .as_object_mut()
                .unwrap()
                .remove("corsMaxAge");
        }
        let reopened = parse_report(&serde_json::to_vec(&value).unwrap()).unwrap();
        let settings = reopened.settings.unwrap();
        assert!(settings.cors_max_age.is_none());
        assert!(
            !settings
                .rows("cors", Language::En)
                .iter()
                .any(|(key, _)| *key == "cors.maxAge")
        );
    }
}
