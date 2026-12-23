mod support;
use support::*;

use header_audit::{
    AuditError, Finding, Report, Status, evaluate, export::ReportFormat, text::Language,
};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};

fn headers(policies: &[&str]) -> HeaderMap {
    let mut result = HeaderMap::new();
    result.insert("content-type", HeaderValue::from_static("text/html"));
    for policy in policies {
        result.append(
            "content-security-policy",
            HeaderValue::from_str(policy).unwrap(),
        );
    }
    result
}

fn findings(headers: &HeaderMap, stopped: bool) -> Vec<Finding> {
    evaluate(
        &Url::parse("https://example.test").unwrap(),
        200,
        headers,
        stopped,
    )
    .unwrap()
}

/// Scripts limited pass, scripts left open are a warning, the rest needs a look.
fn expected_status(detail: &str) -> Status {
    match detail {
        "detail.cspScriptSources" => Status::Pass,
        "detail.cspEmpty"
        | "detail.cspNoScriptPolicy"
        | "detail.cspInline"
        | "detail.cspInlineEval"
        | "detail.cspBroadSources" => Status::Warning,
        _ => Status::Review,
    }
}

fn check(policies: &[&str], detail: &str) {
    let results = findings(&headers(policies), false);
    assert_eq!(results.len(), header_audit::check_ids().len());
    let csp = results.iter().find(|f| f.id == "csp").unwrap();
    assert_eq!(csp.status, expected_status(detail), "{policies:?}");
    assert_eq!(csp.detail_key, detail, "{policies:?}");
    for language in [Language::En, Language::Pl] {
        for key in [csp.detail_key, csp.guidance_key] {
            assert_ne!(language.text(key), key);
        }
    }
}

#[test]
fn csp_distinguishes_absent_report_only_empty_and_script_declarations() {
    let mut input = headers(&[]);
    assert_eq!(findings(&input, false)[2].detail_key, "detail.cspMissing");
    input.insert(
        "content-security-policy-report-only",
        HeaderValue::from_static("script-src 'none'"),
    );
    let report_only = findings(&input, false);
    assert_eq!(report_only[2].status, Status::Warning);
    assert_eq!(report_only[2].detail_key, "detail.cspReportOnly");
    input.insert("content-security-policy", HeaderValue::from_static(""));
    assert_eq!(findings(&input, false)[2].detail_key, "detail.cspEmpty");

    for (policy, detail) in [
        ("", "detail.cspEmpty"),
        (" ;\t ; , ;", "detail.cspEmpty"),
        ("frame-ancestors 'none'", "detail.cspNoScriptPolicy"),
        (
            "sandbox; style-src 'unsafe-inline'",
            "detail.cspNoScriptPolicy",
        ),
        ("script-src-elem 'self'", "detail.cspScriptPartial"),
        ("script-src-attr", "detail.cspScriptPartial"),
        ("default-src 'none'", "detail.cspScriptSources"),
        ("script-src * data:", "detail.cspBroadSources"),
        ("default-src https:", "detail.cspBroadSources"),
        (
            "script-src 'self' HTTP: 'unsafe-eval'",
            "detail.cspBroadSources",
        ),
        (
            "script-src-elem data:; script-src 'none'",
            "detail.cspBroadSources",
        ),
        (
            "script-src-attr *; script-src 'none'",
            "detail.cspScriptSources",
        ),
        (
            "script-src https: 'nonce-abc' 'strict-dynamic'; base-uri 'none'",
            "detail.cspScriptSources",
        ),
        ("script-src 'unsafe-inline'", "detail.cspInline"),
        (
            "script-src 'unsafe-inline' 'nonce-abc'; base-uri 'none'",
            "detail.cspScriptSources",
        ),
        (
            "script-src 'unsafe-inline' 'SHA256-YWJj'",
            "detail.cspScriptSources",
        ),
        (
            "script-src 'unsafe-inline' 'strict-dynamic'",
            "detail.cspScriptSources",
        ),
        ("script-src 'unsafe-inline' 'nonce-'", "detail.cspInline"),
        ("script-src 'unsafe-inline' 'sha1-YWJj'", "detail.cspInline"),
        (
            "script-src 'nonce-abc'; script-src-attr 'unsafe-inline'",
            "detail.cspInline",
        ),
        (
            "script-src 'unsafe-inline' 'unsafe-eval' 'nonce-abc'",
            "detail.cspEval",
        ),
        ("script-src 'unsafe-eval'", "detail.cspEval"),
        (
            "default-src 'unsafe-inline' 'unsafe-eval'",
            "detail.cspInlineEval",
        ),
        (
            "SCRIPT-SRC\t'UNSAFE-INLINE' 'UNSAFE-EVAL'",
            "detail.cspInlineEval",
        ),
        (
            "script-src 'unsafe-inline' 'nonce-abc' 'sha256-YWJj' 'strict-dynamic'; base-uri 'none'",
            "detail.cspScriptSources",
        ),
        (
            "report-uri /script-src/'unsafe-eval'; style-src 'unsafe-inline'",
            "detail.cspNoScriptPolicy",
        ),
        (
            "script-src 'nonce-unsafe-inline' unsafe-inline 'unsafe-eval-extra' https://unsafe-eval.test; base-uri 'none'",
            "detail.cspScriptSources",
        ),
    ] {
        check(&[policy], detail);
    }
}

#[test]
fn csp_uses_first_directives_and_context_specific_fallbacks() {
    for (policy, detail) in [
        (
            "script-src 'none'; script-src 'unsafe-eval'",
            "detail.cspScriptSources",
        ),
        (
            "script-src 'unsafe-eval'; SCRIPT-SRC 'none'",
            "detail.cspEval",
        ),
        (
            "default-src 'unsafe-eval'; script-src",
            "detail.cspScriptSources",
        ),
        (
            "script-src 'none'; default-src 'unsafe-inline'",
            "detail.cspScriptSources",
        ),
        (
            "default-src 'none'; default-src 'unsafe-eval'",
            "detail.cspScriptSources",
        ),
        (
            "script-src 'unsafe-inline'; script-src-elem; script-src-attr",
            "detail.cspScriptSources",
        ),
        (
            "script-src-elem; script-src-attr; default-src 'unsafe-inline'",
            "detail.cspScriptSources",
        ),
        (
            "script-src 'unsafe-inline'; script-src-elem 'none'",
            "detail.cspInline",
        ),
        (
            "script-src 'none'; script-src-elem 'unsafe-inline'",
            "detail.cspInline",
        ),
        (
            "script-src 'none'; script-src-attr 'unsafe-inline'",
            "detail.cspInline",
        ),
        (
            "script-src-elem 'none'; script-src-elem 'unsafe-inline'",
            "detail.cspScriptPartial",
        ),
        (
            "script-src-attr; script-src-attr 'unsafe-inline'",
            "detail.cspScriptPartial",
        ),
        (
            "script-src-elem 'unsafe-eval'; script-src-attr 'unsafe-eval'",
            "detail.cspScriptPartial",
        ),
        (
            "script-src-elem 'none'; script-src-attr 'none'; default-src 'unsafe-eval'",
            "detail.cspEval",
        ),
        (
            "script-src 'wasm-unsafe-eval' 'trusted-types-eval'",
            "detail.cspScriptSources",
        ),
    ] {
        check(&[policy], detail);
    }
}

/// A browser asks every policy, so what one refuses is refused.
#[test]
fn several_policies_are_judged_by_what_all_of_them_allow() {
    for (policies, detail) in [
        (
            vec!["script-src 'none'", "script-src 'unsafe-inline'"],
            "detail.cspScriptSources",
        ),
        (
            vec!["script-src 'unsafe-inline'", "script-src 'none'"],
            "detail.cspScriptSources",
        ),
        (
            vec!["script-src 'unsafe-inline', script-src 'none'"],
            "detail.cspScriptSources",
        ),
        // The policies most sites send twice: one about frames and one about scripts.
        (
            vec!["script-src 'self'", "frame-ancestors 'none'"],
            "detail.cspScriptSources",
        ),
        (
            vec!["script-src 'unsafe-eval'", "frame-ancestors 'none'"],
            "detail.cspEval",
        ),
        (
            vec!["frame-ancestors 'none'", "upgrade-insecure-requests"],
            "detail.cspNoScriptPolicy",
        ),
        // Each policy leaves a gap that the other one closes.
        (
            vec!["script-src https:", "script-src 'self' 'unsafe-inline'"],
            "detail.cspScriptSources",
        ),
        (
            vec!["script-src-elem 'self'", "script-src-attr 'none'"],
            "detail.cspScriptPartial",
        ),
        // The same gap in both.
        (
            vec![
                "script-src 'self' 'unsafe-inline'",
                "default-src * 'unsafe-inline' 'unsafe-eval'",
            ],
            "detail.cspInline",
        ),
        (
            vec!["script-src https:", "default-src * 'nonce-abc'"],
            "detail.cspBroadSources",
        ),
        (
            vec![
                "script-src-attr 'unsafe-inline'; script-src-elem 'self'",
                "frame-ancestors 'none'",
            ],
            "detail.cspInline",
        ),
    ] {
        check(&policies, detail);
    }
    check(&["", "script-src 'none'", " ; "], "detail.cspScriptSources");
    let result = findings(
        &headers(&[
            "script-src 'unsafe-eval'; frame-ancestors *",
            "frame-ancestors 'none'",
        ]),
        false,
    );
    assert_eq!(result[2].guidance_key, "guidance.cspScriptKeywords");
    assert_eq!(result[5].status, Status::Pass);
    assert_eq!(result[5].detail_key, "detail.framingCspDeny");
}

/// An injected base element moves the scripts a nonce trusts to another site.
#[test]
fn a_policy_that_trusts_a_nonce_needs_a_limit_for_the_base_address() {
    for (policies, detail) in [
        (vec!["script-src 'nonce-abc'"], "detail.cspBaseUri"),
        (
            vec!["script-src 'sha256-YWJj' 'strict-dynamic'"],
            "detail.cspBaseUri",
        ),
        (
            vec!["script-src 'nonce-abc'; base-uri https:"],
            "detail.cspBaseUri",
        ),
        // A hash fits only one script, whatever its address.
        (vec!["script-src 'sha256-YWJj'"], "detail.cspScriptSources"),
        (
            vec!["script-src 'nonce-abc'; base-uri 'self'"],
            "detail.cspScriptSources",
        ),
        (
            vec!["script-src 'nonce-abc'", "base-uri 'none'"],
            "detail.cspScriptSources",
        ),
        // The second policy refuses a script from another site.
        (
            vec!["script-src 'nonce-abc'", "script-src 'self'"],
            "detail.cspScriptSources",
        ),
        (
            vec!["script-src 'nonce-abc' 'unsafe-eval'"],
            "detail.cspEval",
        ),
    ] {
        check(&policies, detail);
    }
}

#[test]
fn csp_limits_and_unsupported_suffixes_invalidate_both_inspections() {
    for (policy, detail, frame_detail) in [
        (
            "script-src 'none'; frame-ancestors 'none'".to_owned() + &";".repeat(126),
            "detail.cspScriptSources",
            "detail.framingCspDeny",
        ),
        (
            "script-src 'none'; frame-ancestors 'none'".to_owned() + &";".repeat(127),
            "detail.cspLimited",
            "detail.framingCspLimited",
        ),
        (
            "script-src 'none'; frame-ancestors 'none'".to_owned() + &",".repeat(31),
            "detail.cspScriptSources",
            "detail.framingCspDeny",
        ),
        (
            "script-src 'none'; frame-ancestors 'none'".to_owned() + &",".repeat(32),
            "detail.cspLimited",
            "detail.framingCspLimited",
        ),
        (
            "script-src 'none'; frame-ancestors 'none'; invalid=name value".to_owned(),
            "detail.cspUncertain",
            "detail.framingCspUncertain",
        ),
        (
            "script-src 'none'; frame-ancestors 'none'; report-uri \"/a,script-src 'unsafe-eval'\""
                .to_owned(),
            "detail.cspUncertain",
            "detail.framingCspUncertain",
        ),
    ] {
        let result = findings(&headers(&[&policy]), false);
        assert_eq!(result[2].detail_key, detail);
        assert_eq!(result[5].detail_key, frame_detail);
    }
    let mut input = headers(&["script-src 'none'; frame-ancestors 'none'"]);
    input.append(
        "content-security-policy",
        HeaderValue::from_bytes(b"report-uri /\xff").unwrap(),
    );
    let result = findings(&input, false);
    assert_eq!(result[2].detail_key, "detail.cspUncertain");
    assert_eq!(result[2].guidance_key, "guidance.cspInspect");
    assert_eq!(result[5].detail_key, "detail.framingCspUncertain");

    check(&["script-src 'none'"; 32], "detail.cspScriptSources");
    check(&["script-src 'none'"; 33], "detail.cspLimited");
    let first = format!("script-src 'none'{}", ";".repeat(63));
    let second = format!("frame-ancestors 'none'{}", ";".repeat(63));
    check(&[&first, &second], "detail.cspScriptSources");
    check(&[&(first + ";"), &second], "detail.cspLimited");

    check(
        &[&format!("script-src {}", "a".repeat(16_384 - 11))],
        "detail.cspScriptSources",
    );
    let oversized = headers(&[&"a".repeat(16_385)]);
    assert_eq!(
        evaluate(
            &Url::parse("https://example.test").unwrap(),
            200,
            &oversized,
            false
        )
        .unwrap_err(),
        AuditError::HeadersLimit
    );
}

#[test]
fn csp_preserves_document_and_redirect_qualification() {
    for media in [
        None,
        Some("application/json"),
        Some("text/html"),
        Some("application/xhtml+xml"),
    ] {
        let mut input = headers(&["script-src 'unsafe-inline' 'unsafe-eval'"]);
        input.remove("content-type");
        if let Some(media) = media {
            input.insert("content-type", HeaderValue::from_str(media).unwrap());
        }
        let expected = match media {
            None => "detail.contentTypeUncertain",
            Some("application/json") => "detail.documentOnly",
            _ => "detail.cspInlineEval",
        };
        for status in [200, 401, 403, 500] {
            let result = evaluate(
                &Url::parse("https://example.test").unwrap(),
                status,
                &input,
                false,
            )
            .unwrap();
            assert_eq!(result[2].detail_key, expected);
        }
        assert_eq!(
            findings(&input, true)[2].detail_key,
            "detail.redirectStopped"
        );
    }
}

#[test]
fn csp_details_are_redacted_translated_and_readable_without_reassessment() {
    let input = headers(&[
        "script-src 'unsafe-inline' 'unsafe-eval' 'nonce-private-canary'; report-uri /private-canary",
    ]);
    let report = Report {
        settings: Default::default(),
        http_version: None,
        http3_probe: header_audit::protocol::Http3Probe::NotTested,
        authentication: header_audit::auth::RequestAuthentication::None,
        origin: "https://example.test".to_owned(),
        http_status: 200,
        redirects_followed: 0,
        redirect_stopped: false,
        header_count: input.len(),
        elapsed_ms: 0,
        findings: findings(&input, false),
    };
    let finding = &report.findings[2];
    assert_eq!(finding.guidance_key, "guidance.cspScriptKeywords");
    for language in [Language::En, Language::Pl] {
        for format in [ReportFormat::Json, ReportFormat::Markdown] {
            let bytes = render_report(&report, format, language).unwrap();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(!text.contains("private-canary"));
            if matches!(format, ReportFormat::Json) {
                let loaded = parse_report(&bytes).unwrap();
                assert_eq!(loaded.findings[2].detail_key, finding.detail_key);
                assert_eq!(loaded.findings[2].status, Status::Review);
            } else {
                let plain = text.replace('\\', "");
                assert!(plain.contains(language.text(finding.detail_key)));
                assert!(plain.contains(language.text(finding.guidance_key)));
            }
        }
    }
}
