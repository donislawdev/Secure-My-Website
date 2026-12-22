mod support;
use support::*;

use header_audit::{
    AuditError, Finding, Report, Status, evaluate, export::ReportFormat, text::Language,
};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};

const ORIGIN: &str = "access-control-allow-origin";
const CREDENTIALS: &str = "access-control-allow-credentials";

fn headers(origin: Option<&str>, credentials: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in [(ORIGIN, origin), (CREDENTIALS, credentials)] {
        if let Some(value) = value {
            headers.insert(name, HeaderValue::from_str(value).unwrap());
        }
    }
    headers
}

fn cors(headers: &HeaderMap) -> Finding {
    evaluate(
        &Url::parse("https://example.test").unwrap(),
        200,
        headers,
        false,
    )
    .unwrap()
    .into_iter()
    .find(|f| f.id == "cors")
    .unwrap()
}

#[test]
fn cors_declarations_distinguish_sharing_without_claiming_browser_access() {
    for (origin, credentials, status, detail, guidance) in [
        (
            None,
            None,
            Status::Info,
            "detail.corsMissing",
            "guidance.cors",
        ),
        (
            None,
            Some("true"),
            Status::Info,
            "detail.corsCredentialsWithoutOrigin",
            "guidance.corsCredentials",
        ),
        (
            None,
            Some("false"),
            Status::Info,
            "detail.corsCredentialsWithoutOrigin",
            "guidance.corsCredentials",
        ),
        (
            Some("*"),
            None,
            Status::Review,
            "detail.corsWildcard",
            "guidance.cors",
        ),
        (
            Some("*"),
            Some("true"),
            Status::Review,
            "detail.corsWildcardCredentials",
            "guidance.corsWildcardCredentials",
        ),
        (
            Some("null"),
            None,
            Status::Review,
            "detail.corsNull",
            "guidance.corsNull",
        ),
        (
            Some("null"),
            Some("true"),
            Status::Warning,
            "detail.corsNullCredentials",
            "guidance.corsNull",
        ),
        (
            Some("https://client.example"),
            None,
            Status::Info,
            "detail.corsExplicit",
            "guidance.cors",
        ),
        (
            Some("https://client.example"),
            Some("true"),
            Status::Review,
            "detail.corsExplicitCredentials",
            "guidance.cors",
        ),
        (
            Some(" \t*\t "),
            Some("\ttrue "),
            Status::Review,
            "detail.corsWildcardCredentials",
            "guidance.corsWildcardCredentials",
        ),
    ] {
        let result = cors(&headers(origin, credentials));
        assert_eq!(result.detail_key, detail);
        assert_eq!(result.guidance_key, guidance);
        assert_eq!(result.status, status, "{detail}");
    }
    for origin in ["*", "null", "https://client.example"] {
        for credentials in [
            "",
            " ",
            "True",
            "TRUE",
            "false",
            "1",
            "\"true\"",
            "true, true",
            "true false",
        ] {
            let result = cors(&headers(Some(origin), Some(credentials)));
            assert_eq!(result.status, Status::Review);
            assert_eq!(
                result.detail_key, "detail.corsCredentialsInvalid",
                "{credentials}"
            );
            assert_eq!(result.guidance_key, "guidance.corsCredentials");
        }
    }
}

#[test]
fn repeated_cors_fields_never_select_a_value_even_when_identical() {
    for name in [ORIGIN, CREDENTIALS] {
        for (first, second) in [
            ("true", "true"),
            ("true", "false"),
            ("false", "true"),
            ("*", "null"),
            ("null", "*"),
        ] {
            let mut fields = headers(Some("*"), Some("true"));
            fields.insert(name, HeaderValue::from_str(first).unwrap());
            fields.append(name, HeaderValue::from_str(second).unwrap());
            let result = cors(&fields);
            assert_eq!(result.status, Status::Review);
            assert_eq!(result.detail_key, "detail.corsUncertain", "{name}");
            assert_eq!(result.guidance_key, "guidance.corsInspect");
        }
    }
}

#[test]
fn unsupported_origins_and_bytes_are_not_normalized_into_permissions() {
    for origin in [
        "",
        " \t ",
        "NULL",
        "\"null\"",
        "*, *",
        "https://a.test https://b.test",
        "https://a.test, https://b.test",
        "https://a.test/",
        "https://a.test/path",
        "https://a.test?secret=canary",
        "https://a.test#canary",
        "https://user:canary@a.test",
        "HTTPS://a.test",
        "https://A.test",
        "https://a.test:443",
        "https://*.a.test",
        "https://a.test:\t443",
        "https:\\a.test",
        "file:///",
        "ftp://a.test",
        "https://a.test:65536",
    ] {
        let result = cors(&headers(Some(origin), Some("true")));
        assert_eq!(result.status, Status::Review);
        assert_eq!(result.detail_key, "detail.corsOriginUnassessed", "{origin}");
    }
    for origin in [
        "http://client.example",
        "https://client.example:8443",
        "https://127.0.0.1",
        "https://[::1]:8443",
        "https://xn--bcher-kva.example",
    ] {
        assert_eq!(
            cors(&headers(Some(origin), None)).detail_key,
            "detail.corsExplicit"
        );
    }
    for name in [ORIGIN, CREDENTIALS] {
        let mut fields = headers(Some("*"), Some("true"));
        fields.insert(
            name,
            HeaderValue::from_bytes(b"private-\xff-canary").unwrap(),
        );
        assert_eq!(cors(&fields).detail_key, "detail.corsUncertain");
    }
}

#[test]
fn cors_inspection_obeys_origin_and_shared_header_limits() {
    // A synthetic serialized host, not a claim that DNS can resolve this name.
    let origin = format!("https://{}", "a".repeat(4088));
    assert_eq!(origin.len(), 4096);
    assert_eq!(
        cors(&headers(Some(&origin), None)).detail_key,
        "detail.corsExplicit"
    );
    assert_eq!(
        cors(&headers(Some(&(origin + "a")), None)).detail_key,
        "detail.corsOriginUnassessed"
    );
    let url = Url::parse("https://example.test").unwrap();
    let fields = headers(Some(&"a".repeat(16_385)), None);
    assert_eq!(
        evaluate(&url, 200, &fields, false).unwrap_err(),
        AuditError::HeadersLimit
    );
}

#[test]
fn cors_applies_to_api_and_error_responses_but_not_stopped_redirects() {
    for status in [200, 401, 403, 500] {
        for media in [None, Some("application/json"), Some("text/html")] {
            let mut fields = headers(Some("null"), Some("true"));
            if let Some(media) = media {
                fields.insert("content-type", HeaderValue::from_str(media).unwrap());
            }
            let url = Url::parse("https://example.test").unwrap();
            let findings = evaluate(&url, status, &fields, false).unwrap();
            assert_eq!(findings.len(), header_audit::check_ids().len());
            assert_eq!(
                findings.iter().find(|f| f.id == "cors").unwrap().detail_key,
                "detail.corsNullCredentials"
            );
            let stopped = evaluate(&url, 302, &fields, true).unwrap();
            assert_eq!(
                stopped.iter().find(|f| f.id == "cors").unwrap().detail_key,
                "detail.redirectStopped"
            );
            assert_eq!(
                stopped
                    .iter()
                    .find(|f| f.id == "cors")
                    .unwrap()
                    .guidance_key,
                "guidance.redirect"
            );
        }
    }
}

#[test]
fn cors_exports_are_translated_redacted_and_readable_without_reassessment() {
    for (origin, credentials) in [
        (Some("https://private-canary.example"), Some("true")),
        (Some("https://private-canary.example/secret"), None),
        (Some("*"), Some("private-canary")),
        (Some("null"), Some("true")),
        (None, Some("true")),
    ] {
        let fields = headers(origin, credentials);
        let report = Report {
            settings: Default::default(),
            http_version: None,
            http3_probe: header_audit::protocol::Http3Probe::NotTested,
            authentication: header_audit::auth::RequestAuthentication::None,
            origin: "https://example.test".to_owned(),
            http_status: 200,
            redirects_followed: 0,
            redirect_stopped: false,
            header_count: fields.len(),
            elapsed_ms: 0,
            findings: evaluate(
                &Url::parse("https://example.test").unwrap(),
                200,
                &fields,
                false,
            )
            .unwrap(),
        };
        let finding = report.findings.iter().find(|f| f.id == "cors").unwrap();
        for language in [Language::En, Language::Pl] {
            for key in [finding.detail_key, finding.guidance_key] {
                assert_ne!(language.text(key), key);
            }
            for format in [ReportFormat::Json, ReportFormat::Markdown] {
                let bytes = render_report(&report, format, language).unwrap();
                let text = std::str::from_utf8(&bytes).unwrap();
                assert!(!text.contains("private-canary"));
                assert!(!text.contains("/secret"));
                if matches!(format, ReportFormat::Json) {
                    let loaded = parse_report(&bytes).unwrap();
                    assert_eq!(
                        loaded
                            .findings
                            .iter()
                            .find(|f| f.id == "cors")
                            .unwrap()
                            .detail_key,
                        finding.detail_key
                    );
                } else {
                    // The renderer escapes punctuation in these fixed resource strings.
                    let plain = text.replace('\\', "");
                    assert!(plain.contains(language.text(finding.detail_key)));
                    // Only a check that asks for action says what to do.
                    if header_audit::render::asks_for_action(finding.status) {
                        assert!(plain.contains(language.text(finding.guidance_key)));
                    }
                }
            }
        }
    }
}
