use crate::{
    CorsExposure, ObservedSettings, Report,
    auth::RequestAuthentication,
    export::{ReportFormat, render_report},
    import::parse_report,
    text::Language,
};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Value, json};

pub(super) fn report(headers: &HeaderMap, status: u16, stopped: bool) -> Report {
    let url = Url::parse("https://example.test").unwrap();
    let mut settings = ObservedSettings::default();
    let findings =
        crate::rules::evaluate_chain(&url, &url, status, headers, stopped, &mut settings).unwrap();
    Report {
        schema_version: 3,
        settings: Some(settings),
        http_version: None,
        http3_probe: None,
        authentication: RequestAuthentication::None,
        origin: url.origin().ascii_serialization(),
        http_status: status,
        redirects_followed: 0,
        redirect_stopped: stopped,
        header_count: headers.len(),
        elapsed_ms: 0,
        findings,
    }
}

fn headers(fields: &[String]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in fields {
        headers.append(
            "access-control-expose-headers",
            HeaderValue::from_str(value).unwrap(),
        );
    }
    headers.insert("etag", HeaderValue::from_static("secret-response-value"));
    headers.insert(
        "set-cookie",
        HeaderValue::from_static("session=secret-response-value"),
    );
    headers
}

#[test]
fn cors_exposure_declarations_survive_reports_without_copying_response_values() {
    #[derive(Deserialize)]
    struct Case {
        fields: Vec<String>,
        expected: Value,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../tests/fixtures/cors-exposure.json")).unwrap();
    for case in cases {
        let fields = headers(&case.fields);
        let r = report(&fields, 200, false);
        assert_eq!(r.findings[7].detail_key, "detail.corsMissing");
        let encoded = render_report(&r, ReportFormat::Json, Language::En).unwrap();
        let json: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(json["settings"]["corsExposure"], case.expected);
        assert!(!String::from_utf8_lossy(&encoded).contains("secret"));
        let reopened = parse_report(&encoded).unwrap();
        assert_eq!(reopened.findings, r.findings);
        let exposure = reopened
            .settings
            .as_ref()
            .unwrap()
            .cors_exposure
            .as_ref()
            .unwrap();
        assert!(exposure.valid(false));
        for language in [Language::En, Language::Pl] {
            let rows = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("cors", language);
            let text = String::from_utf8(
                render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "")
            .replace("&amp;", "&");
            for (label, value) in exposure.exposure_rows(language) {
                assert_ne!(language.text(label), label);
                assert!(rows.contains(&(language.text(label).to_owned(), value.clone())));
                assert!(text.contains(&value), "missing row {label}: {value}");
            }
            if let CorsExposure::Names(names) = exposure {
                for (key, expected) in [
                    ("cors.exposeWildcardNote", names.iter().any(|n| n == "*")),
                    (
                        "cors.exposeForbiddenNote",
                        names
                            .iter()
                            .any(|n| matches!(n.as_str(), "*" | "set-cookie" | "set-cookie2")),
                    ),
                ] {
                    assert_eq!(text.contains(language.text(key)), expected);
                }
            }
        }
        for credentials in [None, Some("true"), Some("false")] {
            let mut fields = fields.clone();
            if let Some(value) = credentials {
                fields.insert(
                    "access-control-allow-credentials",
                    HeaderValue::from_str(value).unwrap(),
                );
            }
            assert_eq!(
                report(&fields, 200, false)
                    .settings
                    .unwrap()
                    .cors_exposure
                    .as_ref(),
                Some(exposure)
            );
        }
    }
}

#[test]
fn cors_exposure_obeys_response_scope_and_never_truncates_invalid_or_limited_lists() {
    let names: Vec<String> = (0..64)
        .map(|i| format!("x{i:02}{}", "a".repeat(29)))
        .collect();
    for (value, expected) in [
        (names.join(","), CorsExposure::Names(names.clone())),
        (format!("a{}", names.join(",")), CorsExposure::Limited),
        (
            ["etag"; 64].join(","),
            CorsExposure::Names(vec!["etag".into()]),
        ),
        (["etag"; 65].join(","), CorsExposure::Limited),
        (",".repeat(64), CorsExposure::Limited),
        (
            format!("{},broken token", "a".repeat(2049)),
            CorsExposure::Invalid,
        ),
        ("a".repeat(2049), CorsExposure::Limited),
    ] {
        let r = report(&headers(&[value]), 200, false);
        assert_eq!(r.settings.as_ref().unwrap().cors_exposure, Some(expected));
        assert!(
            parse_report(&render_report(&r, ReportFormat::Json, Language::En).unwrap()).is_ok()
        );
    }
    let mut fields = headers(&["ETag".into()]);
    fields.append(
        "access-control-expose-headers",
        HeaderValue::from_bytes(b"x-\xff").unwrap(),
    );
    assert_eq!(
        report(&fields, 200, false).settings.unwrap().cors_exposure,
        Some(CorsExposure::Invalid)
    );
    let fields = headers(&["*".into()]);
    for status in [200, 204, 401, 403, 500] {
        assert_eq!(
            report(&fields, status, false)
                .settings
                .unwrap()
                .cors_exposure,
            Some(CorsExposure::Names(vec!["*".into()]))
        );
    }
    for (status, stopped) in [(304, false), (302, true)] {
        assert!(
            report(&fields, status, stopped)
                .settings
                .unwrap()
                .cors_exposure
                .is_none()
        );
    }
}

#[test]
fn cors_exposure_import_rejects_inconsistent_names_and_preserves_missing_observations() {
    let mut value =
        serde_json::to_value(report(&headers(&["etag,x-request-id".into()]), 200, false)).unwrap();
    let parse = |value: &Value| parse_report(&serde_json::to_vec(value).unwrap());
    assert!(parse(&value).is_ok());
    for exposure in [
        json!("unknown"),
        json!([]),
        json!({}),
        json!({"names":null}),
        json!({"names":"etag"}),
        json!({"names":[1]}),
        json!({"names":[""]}),
        json!({"names":["x y"]}),
        json!({"names":["x\n"]}),
        json!({"names":["\u{e9}"]}),
        json!({"names":["<img>"]}),
        json!({"names":["ETag"]}),
        json!({"names":["etag","etag"]}),
        json!({"names":["a".repeat(2049)]}),
        json!({"names":(0..65).map(|i| format!("x{i}")).collect::<Vec<_>>()}),
        json!({"names":[],"missing":null}),
    ] {
        value["settings"]["corsExposure"] = exposure;
        assert!(
            parse(&value).is_err(),
            "{}",
            value["settings"]["corsExposure"]
        );
    }
    for exposure in [
        json!(null),
        json!("missing"),
        json!("invalid"),
        json!("limited"),
        json!({"names":[]}),
    ] {
        value["settings"]["corsExposure"] = exposure;
        assert!(parse(&value).is_ok());
    }
    value["settings"]
        .as_object_mut()
        .unwrap()
        .remove("corsExposure");
    let legacy = parse(&value).unwrap();
    assert!(legacy.settings.unwrap().cors_exposure.is_none());
}
