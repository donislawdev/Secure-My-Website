//! The example result on the repository's social preview is what this engine
//! says about the headers in .github/social-preview/example-headers.txt. This
//! test keeps example-report.json equal to that answer, so the picture cannot
//! show a verdict the program would not give. When it fails, run it again with
//! UPDATE_SOCIAL_PREVIEW=1 to rewrite the file, then draw the picture again as
//! .github/social-preview/README.md describes.

use crate::{
    ObservedSettings, Report,
    auth::RequestAuthentication,
    export::ReportFormat,
    http_entry::{HttpEntry, HttpEntryEnd, HttpStep},
    protocol::{Http3Probe, HttpVersion},
    rules,
    test_support::{render_report, report_json},
    text::Language,
};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use std::path::PathBuf;

const ADDRESS: &str = "https://shop.example/";
const HEADERS: &str = include_str!("../../../.github/social-preview/example-headers.txt");
const SAVED: &str = include_str!("../../../.github/social-preview/example-report.json");

fn headers(text: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line.split_once(':').expect("a header line is name: value");
        headers.append(
            HeaderName::from_bytes(name.trim().as_bytes()).expect("a header name"),
            HeaderValue::from_str(value.trim()).expect("a header value"),
        );
    }
    headers
}

/// The report of one GET of the example address that got these headers back.
fn example_report(text: &str) -> Report {
    let url = Url::parse(ADDRESS).unwrap();
    let headers = headers(text);
    let mut settings = ObservedSettings::default();
    let mut findings = rules::evaluate_response(
        &url,
        &url,
        200,
        &headers,
        false,
        &mut settings,
        rules::Chain::new(RequestAuthentication::None),
    )
    .expect("the example headers are valid");
    // The example shop sends http:// visitors straight to its https:// address.
    let entry = HttpEntry {
        steps: vec![
            HttpStep {
                address: "http://shop.example/".into(),
                status: 301,
            },
            HttpStep {
                address: ADDRESS.into(),
                status: 200,
            },
        ],
        end: HttpEntryEnd::Page,
    };
    if let Some(slot) = findings.iter_mut().find(|f| f.id == "redirect") {
        *slot = rules::redirect::evaluate(&entry);
    }
    settings.http_entry = Some(entry);
    Report {
        settings,
        http_version: Some(HttpVersion::Http2),
        http3_probe: Http3Probe::NotTested,
        authentication: RequestAuthentication::None,
        origin: url.origin().ascii_serialization(),
        http_status: 200,
        redirects_followed: 0,
        redirect_stopped: false,
        header_count: headers.len(),
        elapsed_ms: 212,
        findings,
    }
}

fn report_text(report: &Report) -> String {
    let bytes = render_report(report, ReportFormat::Json, Language::En).unwrap();
    serde_json::to_string_pretty(&report_json(&bytes)).unwrap() + "\n"
}

#[test]
fn the_social_preview_shows_what_the_engine_says() {
    let answer = report_text(&example_report(HEADERS));
    if std::env::var_os("UPDATE_SOCIAL_PREVIEW").is_some() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.github/social-preview/example-report.json");
        std::fs::write(path, &answer).unwrap();
        return;
    }
    assert!(
        SAVED.replace("\r\n", "\n") == answer,
        "example-report.json is not what the engine says about example-headers.txt. \
         Run this test with UPDATE_SOCIAL_PREVIEW=1 and draw the social preview again."
    );
}

#[test]
fn the_social_preview_test_sees_a_changed_header() {
    // Canary: without its cookie the example site gets another answer, so a
    // saved answer for the old headers would fail the test above.
    let without_cookie: String = HEADERS
        .lines()
        .filter(|line| !line.starts_with("set-cookie"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_ne!(
        report_text(&example_report(&without_cookie)),
        report_text(&example_report(HEADERS))
    );
}
