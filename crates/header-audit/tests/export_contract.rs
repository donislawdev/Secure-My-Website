use header_audit::{
    Report, Status, evaluate,
    export::{ExportError, ReportFormat, render_report, save_report},
    text::Language,
};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};
use std::fs;

fn report() -> Report {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/html"));
    headers.insert(
        "set-cookie",
        HeaderValue::from_static("session=private-canary"),
    );
    let url = Url::parse("https://example.test/private-path?token=private-canary").unwrap();
    Report {
        schema_version: 3,
        http_version: None,
        http3_probe: None,
        authentication: header_audit::auth::RequestAuthentication::None,
        origin: url.origin().ascii_serialization(),
        http_status: 200,
        redirects_followed: 0,
        redirect_stopped: false,
        header_count: headers.len(),
        elapsed_ms: 12,
        findings: evaluate(&url, 200, &headers, false).unwrap(),
    }
}

#[test]
fn json_export_keeps_the_original_schema_and_does_not_translate_data() {
    let report = report();
    let en = render_report(&report, ReportFormat::Json, Language::En).unwrap();
    let pl = render_report(&report, ReportFormat::Json, Language::Pl).unwrap();
    assert_eq!(en, pl);
    let value: serde_json::Value = serde_json::from_slice(&en).unwrap();
    assert_eq!(value, serde_json::to_value(&report).unwrap());
    assert_eq!(value["schemaVersion"], 3);
    for (finding, encoded) in report
        .findings
        .iter()
        .zip(value["findings"].as_array().unwrap())
    {
        assert_eq!(encoded["guidanceKey"], finding.guidance_key);
    }
    assert!(en.ends_with(b"\n"));
}

#[test]
fn markdown_retains_all_findings_uncertainty_scope_and_privacy_in_both_languages() {
    let mut report = report();
    report.http_status = 302;
    report.redirect_stopped = true;
    report.findings = evaluate(
        &Url::parse(&report.origin).unwrap(),
        302,
        &HeaderMap::new(),
        true,
    )
    .unwrap();
    for language in [Language::En, Language::Pl] {
        let bytes = render_report(&report, ReportFormat::Markdown, language).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(text.lines().filter(|l| l.starts_with("## ")).count(), 8);
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("## ") && l.ends_with(language.text("status.review")))
                .count(),
            7
        );
        for key in [
            "app.redirectNotice",
            "app.statusNotice",
            "app.scope",
            "report.privacy",
            "finding.nextStep",
        ]
        .into_iter()
        .chain(report.findings.iter().map(|f| f.guidance_key))
        {
            // Compare words without punctuation, since Markdown safely escapes punctuation.
            let words = |s: &str| {
                s.split(|ch: char| !ch.is_alphanumeric())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            assert!(
                words(&text).contains(&words(language.text(key))),
                "missing {key}"
            );
        }
        for secret in ["private-canary", "private-path", "set-cookie", "token="] {
            assert!(!text.contains(secret));
        }
    }
}

#[test]
fn markdown_treats_embedded_markup_as_text_and_rejects_oversized_output() {
    let mut report = report();
    report.origin = "<script>bad</script>\n![x](https://example.test/image)&`".into();
    let text =
        String::from_utf8(render_report(&report, ReportFormat::Markdown, Language::En).unwrap())
            .unwrap();
    assert!(!text.contains("<script>"));
    assert!(!text.contains("![x]("));
    assert!(text.contains("&lt;script&gt;"));
    report.origin = "a".repeat(65_537);
    for format in [ReportFormat::Json, ReportFormat::Markdown] {
        assert_eq!(
            render_report(&report, format, Language::En),
            Err(ExportError::Render)
        );
    }
}

#[test]
fn saving_creates_a_complete_new_utf8_file_without_replacing_existing_targets() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory
        .path()
        .join("report-\u{17c}\u{f3}\u{142}\u{107}.md");
    let report = report();
    save_report(&report, ReportFormat::Markdown, Language::Pl, &target).unwrap();
    assert_eq!(
        fs::read(&target).unwrap(),
        render_report(&report, ReportFormat::Markdown, Language::Pl).unwrap()
    );
    for contents in [b"original contents".as_slice(), b""] {
        fs::write(&target, contents).unwrap();
        assert_eq!(
            save_report(&report, ReportFormat::Json, Language::En, &target),
            Err(ExportError::Exists)
        );
        assert_eq!(fs::read(&target).unwrap(), contents);
    }
    assert_eq!(
        save_report(&report, ReportFormat::Json, Language::En, directory.path()),
        Err(ExportError::Exists)
    );
    assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    assert!(report.findings.iter().any(|f| f.status == Status::Warning));
}

#[test]
fn missing_parent_and_render_failure_do_not_create_a_report() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("missing").join("report.json");
    assert_eq!(
        save_report(&report(), ReportFormat::Json, Language::En, &target),
        Err(ExportError::Write)
    );
    assert!(!target.exists());
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    let mut report = report();
    report.origin = "a".repeat(65_537);
    assert_eq!(
        save_report(
            &report,
            ReportFormat::Json,
            Language::En,
            &directory.path().join("report.json")
        ),
        Err(ExportError::Render)
    );
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn a_dangling_symlink_is_not_replaced_or_followed() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("report.json");
    let destination = directory.path().join("private-file");
    symlink(&destination, &target).unwrap();
    assert_eq!(
        save_report(&report(), ReportFormat::Json, Language::En, &target),
        Err(ExportError::Exists)
    );
    assert!(target.symlink_metadata().unwrap().is_symlink());
    assert!(!destination.exists());
}

#[cfg(windows)]
#[test]
fn windows_alternate_data_streams_are_not_report_targets() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("existing.txt");
    fs::write(&target, b"original").unwrap();
    assert_eq!(
        save_report(
            &report(),
            ReportFormat::Json,
            Language::En,
            &directory.path().join("existing.txt:report")
        ),
        Err(ExportError::InvalidPath)
    );
    assert_eq!(fs::read(target).unwrap(), b"original");
}
