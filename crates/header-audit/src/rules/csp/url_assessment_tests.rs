use super::*;
use crate::{ObservedSettings, export::ReportFormat, import::parse_report, text::Language};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Case {
    input: String,
    directives: BTreeMap<String, Vec<String>>,
    object: (Option<String>, String),
    base: (Option<String>, String),
    form: (Option<String>, String),
}

#[test]
fn csp_url_assessments_survive_parsing_saved_reports_and_markdown() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/csp-url-assessments.json"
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
            HeaderValue::from_static("base-uri *; form-action *"),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_str(&case.input).unwrap(),
        );
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert_eq!(
            serde_json::to_value(&settings).unwrap()["csp"]["enforced"]["policies"][0]["directives"],
            serde_json::to_value(&case.directives).unwrap()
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
            let markdown = String::from_utf8(
                crate::export::render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "")
            .replace("&lt;", "<")
            .replace("&gt;", ">");
            for mode in ["value.enforcement", "value.reportOnly"] {
                let policy = language
                    .text("csp.policy")
                    .replace("{mode}", language.text(mode))
                    .replace("{number}", "1");
                for (kind, (name, key)) in [
                    ("object", &case.object),
                    ("base", &case.base),
                    ("form", &case.form),
                ] {
                    assert_ne!(language.text(key), key);
                    let label = language
                        .text(&format!("csp.{kind}Assessment"))
                        .replace("{policy}", &policy);
                    let mut expected = name.as_ref().map_or_else(
                        || language.text(key).to_owned(),
                        |name| {
                            language
                                .text("csp.urlSelected")
                                .replace("{assessment}", language.text(key))
                                .replace("{name}", name)
                        },
                    );
                    if mode == "value.reportOnly" {
                        expected.push('\n');
                        expected.push_str(language.text("csp.reportOnlyNotice"));
                    }
                    assert_eq!(
                        rows.iter().find(|(k, _)| k == &label).map(|(_, v)| v),
                        Some(&expected),
                        "{}: {mode}: {kind}",
                        case.input
                    );
                    assert!(markdown.contains(&label));
                    assert!(markdown.contains(language.text(key)));
                }
            }
            // The second policy must not supply a missing restriction to the first.
            let policy = language
                .text("csp.policy")
                .replace("{mode}", language.text("value.enforcement"))
                .replace("{number}", "2");
            for kind in ["base", "form"] {
                let label = language
                    .text(&format!("csp.{kind}Assessment"))
                    .replace("{policy}", &policy);
                assert!(
                    rows.iter()
                        .any(|(k, v)| k == &label && v.contains(language.text("csp.urlBroad")))
                );
            }
        }
    }
}
