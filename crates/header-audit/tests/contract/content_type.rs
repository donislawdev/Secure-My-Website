use header_audit::{AuditError, Finding, MAX_VALUE_BYTES, Status, evaluate};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};

const DOCUMENT_CHECKS: [&str; 8] = [
    "csp",
    "referrer",
    "framing",
    "permissions",
    "mixed",
    "integrity",
    "cspload",
    "reporting",
];

fn headers(values: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    for value in values {
        headers.append("content-type", HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn findings(headers: &HeaderMap) -> Vec<Finding> {
    evaluate(
        &Url::parse("https://example.test/").unwrap(),
        200,
        headers,
        false,
    )
    .unwrap()
}

fn assert_document_results(headers: &HeaderMap, status: Status, detail: &str) {
    let result = findings(headers);
    assert_eq!(result.len(), header_audit::check_ids().len());
    for id in DOCUMENT_CHECKS {
        let finding = result.iter().find(|finding| finding.id == id).unwrap();
        assert_eq!(finding.status, status, "{id}");
        assert_eq!(finding.detail_key, detail, "{id}");
    }
    // Type uncertainty must not erase independent evidence from the response.
    for (id, status) in [
        ("https", Status::Pass),
        ("hsts", Status::Warning),
        (
            "nosniff",
            if detail == "detail.contentTypeUncertain" {
                Status::Review
            } else {
                Status::Pass
            },
        ),
        ("cors", Status::Info),
    ] {
        assert_eq!(
            result
                .iter()
                .find(|finding| finding.id == id)
                .unwrap()
                .status,
            status,
            "{id}"
        );
    }
}

#[test]
fn missing_or_unsupported_content_types_require_review_for_all_document_checks() {
    assert_document_results(&headers(&[]), Status::Review, "detail.contentTypeUncertain");
    for value in [
        "",
        " \t",
        "text",
        "text/",
        "/html",
        "text /html",
        "text/ html",
        "text/html/extra",
        "text/html garbage",
        "\"text/html\"",
        "text/*",
        "*/*",
        "unknown/unknown",
        "APPLICATION/UNKNOWN",
        "application/json, text/html",
        "text/html, application/json",
        "text/plain;charset=gbk, text/html",
        "application/json; charset",
        "text/html; charset=",
        "text/html; charset =utf-8",
        "text/html; charset= utf-8",
        "text/html; charset=\"unterminated",
        "text/html; charset=\"utf-8\"junk",
        "text/html; x=\"escape\\",
    ] {
        assert_document_results(
            &headers(&[value]),
            Status::Review,
            "detail.contentTypeUncertain",
        );
    }
    let mut input = headers(&[]);
    input.insert(
        "content-type",
        HeaderValue::from_bytes(b"text/html; x=\"\xff\"").unwrap(),
    );
    assert_document_results(&input, Status::Review, "detail.contentTypeUncertain");
}

#[test]
fn repeated_content_types_are_uncertain_even_when_identical() {
    for values in [
        ["text/html", "application/json"],
        ["application/json", "text/html"],
        ["text/html", "text/html"],
        ["application/json", "application/json"],
        ["text/html", ""],
        ["", "text/html"],
    ] {
        assert_document_results(
            &headers(&values),
            Status::Review,
            "detail.contentTypeUncertain",
        );
    }
}

#[test]
fn declared_html_runs_each_document_rule_including_quoted_parameters() {
    for value in [
        "text/html",
        "APPLICATION/XHTML+XML",
        " \tText/HTML\t ",
        "text/html; charset=utf-8",
        "text/html ; charset=\"UTF-8\";",
        "text/html;;; charset=utf-8; charset=us-ascii",
        "text/html; x=\"application/json, text/plain; charset=unknown\"",
        "text/html; x=\"escaped\\\"quote\\\\slash\"; y=\"\"",
    ] {
        let result = findings(&headers(&[value]));
        for (id, status, detail) in [
            ("csp", Status::Warning, "detail.cspMissing"),
            ("referrer", Status::Info, "detail.referrerMissing"),
            ("framing", Status::Warning, "detail.framingMissing"),
            ("permissions", Status::Info, "detail.permissionsMissing"),
        ] {
            let finding = result.iter().find(|finding| finding.id == id).unwrap();
            assert_eq!(finding.status, status, "{id} for {value:?}");
            assert_eq!(finding.detail_key, detail, "{id} for {value:?}");
        }
    }
}

#[test]
fn other_declared_types_remain_outside_the_html_check_scope() {
    for value in [
        "application/json",
        "application/problem+json; charset=utf-8",
        "TEXT/PLAIN; charset=\"utf-8\"",
        "image/svg+xml",
        "application/octet-stream",
        "application/json; note=\"text/html, text/html\"",
    ] {
        assert_document_results(
            &headers(&[value]),
            Status::NotApplicable,
            "detail.documentOnly",
        );
    }
}

#[test]
fn type_uncertainty_cannot_be_overridden_by_positive_policy_headers() {
    let mut input = headers(&[]);
    input.insert(
        "content-security-policy",
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    input.insert("x-frame-options", HeaderValue::from_static("DENY"));
    input.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    input.insert("permissions-policy", HeaderValue::from_static("camera=()"));
    assert_document_results(&input, Status::Review, "detail.contentTypeUncertain");
}

#[test]
fn shared_limits_apply_before_type_qualification_without_truncation() {
    let prefix = "text/html; x=\"";
    let at_limit = format!(
        "{prefix}{}\"",
        "x".repeat(MAX_VALUE_BYTES - prefix.len() - 1)
    );
    assert_eq!(findings(&headers(&[&at_limit]))[2].status, Status::Warning);
    // A comma at the end must still invalidate the declaration, not disappear in a cut.
    let combined = format!(
        "text/html; x={},",
        "x".repeat(MAX_VALUE_BYTES - "text/html; x=,".len())
    );
    assert_document_results(
        &headers(&[&combined]),
        Status::Review,
        "detail.contentTypeUncertain",
    );
    let too_large = format!("{at_limit} ");
    let url = Url::parse("https://example.test/").unwrap();
    let fields = headers(&[&too_large]);
    for code in [200, 204, 205, 304] {
        assert_eq!(
            evaluate(&url, code, &fields, false).unwrap_err(),
            AuditError::HeadersLimit
        );
    }
}

#[test]
fn a_stopped_redirect_stays_unassessed_regardless_of_content_type() {
    for values in [
        vec![],
        vec!["text/html"],
        vec!["application/json"],
        vec!["bad/type, text/html"],
    ] {
        let result = evaluate(
            &Url::parse("https://example.test/").unwrap(),
            302,
            &headers(&values),
            true,
        )
        .unwrap();
        assert_eq!(result.len(), header_audit::check_ids().len());
        // Browsers keep cookies from a redirect, anyone can read its headers,
        // and caches can keep it, so those checks still apply. The redirect
        // check reads a request of its own.
        for finding in result[1..].iter().filter(|f| {
            !matches!(
                f.id,
                "cookies"
                    | "disclosure"
                    | "cache"
                    | "redirect"
                    | "securitytxt"
                    | "caa"
                    | "dnssec"
                    | "ipv6"
                    | "spf"
                    | "dmarc"
                    | "mtasts"
                    | "preloadlist"
                    | "exposedfiles"
            )
        }) {
            assert_eq!(finding.status, Status::Review);
            assert_eq!(finding.detail_key, "detail.redirectStopped");
        }
    }
}

#[test]
fn no_content_and_reset_content_skip_only_document_checks() {
    let url = Url::parse("https://example.test/").unwrap();
    for code in [204, 205] {
        for values in [
            vec![],
            vec!["text/html"],
            vec!["application/json", "text/html"],
        ] {
            let mut fields = headers(&values);
            fields.insert("x-frame-options", HeaderValue::from_static("DENY"));
            fields.insert("access-control-allow-origin", HeaderValue::from_static("*"));
            let result = evaluate(&url, code, &fields, false).unwrap();
            let ordinary = evaluate(&url, 200, &fields, false).unwrap();
            assert_eq!(result.len(), header_audit::check_ids().len());
            for (f, control) in result.iter().zip(&ordinary) {
                assert_eq!(f.id, control.id);
                if DOCUMENT_CHECKS.contains(&f.id) {
                    assert_eq!(
                        (f.status, f.detail_key, f.guidance_key),
                        (
                            Status::NotApplicable,
                            "detail.noDocument",
                            "guidance.noDocument"
                        ),
                        "{code} {}",
                        f.id
                    );
                } else if f.id == "nosniff" {
                    assert_eq!((f.status, f.detail_key), (Status::Pass, "detail.nosniff"));
                } else if f.id == "isolation" {
                    // Nothing to open or embed, whatever the response type.
                    assert_eq!(
                        (f.status, f.detail_key, f.guidance_key),
                        (
                            Status::NotApplicable,
                            "detail.isolationNoDocument",
                            "guidance.noDocument"
                        ),
                        "{code}"
                    );
                } else {
                    assert_eq!(
                        (f.status, f.detail_key),
                        (control.status, control.detail_key),
                        "{code} {}",
                        f.id
                    );
                }
            }
        }
    }
}

#[test]
fn not_modified_cannot_establish_cached_policies_from_supplied_or_missing_fields() {
    let url = Url::parse("https://example.test/").unwrap();
    let mut populated = headers(&["text/html"]);
    for (name, value) in [
        ("strict-transport-security", "max-age=31536000"),
        ("content-security-policy", "frame-ancestors 'none'"),
        ("referrer-policy", "unsafe-url"),
        ("permissions-policy", "camera=()"),
        ("access-control-allow-origin", "*"),
        ("x-xss-protection", "1; mode=block"),
        ("cross-origin-opener-policy", "same-origin"),
    ] {
        populated.insert(name, HeaderValue::from_static(value));
    }
    for (fields, hsts) in [
        (&HeaderMap::new(), Status::Warning),
        (&populated, Status::Pass),
    ] {
        let result = evaluate(&url, 304, fields, false).unwrap();
        assert_eq!(result.len(), header_audit::check_ids().len());
        for f in &result {
            match f.id {
                "https" => assert_eq!(f.status, Status::Pass),
                "hsts" => assert_eq!(f.status, hsts),
                "cookies" => assert_eq!(f.detail_key, "detail.cookiesNone"),
                "disclosure" => assert_eq!(f.detail_key, "detail.disclosureNone"),
                "cache" => assert_eq!(f.detail_key, "detail.cacheNoMarker"),
                "redirect" => assert_eq!(f.detail_key, "detail.redirectNotChecked"),
                "securitytxt" => assert_eq!(f.detail_key, "detail.securityTxtNotChecked"),
                "caa" => assert_eq!(f.detail_key, "detail.caaNotChecked"),
                "dnssec" => assert_eq!(f.detail_key, "detail.dnssecNotChecked"),
                "ipv6" => assert_eq!(f.detail_key, "detail.ipv6NotChecked"),
                "spf" | "dmarc" | "mtasts" => {
                    assert_eq!(f.detail_key, "detail.mailNotChecked");
                }
                "preloadlist" => assert_eq!(f.detail_key, "detail.preloadListOff"),
                "exposedfiles" => assert_eq!(f.detail_key, "detail.exposedFilesOff"),
                _ => assert_eq!(
                    (f.status, f.detail_key, f.guidance_key),
                    (Status::Review, "detail.notModified", "guidance.notModified"),
                    "{}",
                    f.id
                ),
            }
        }
    }
    // Content-Length alone does not put an HTML error page outside the audit.
    populated.insert("content-length", HeaderValue::from_static("0"));
    assert_eq!(
        evaluate(&url, 404, &populated, false)
            .unwrap()
            .iter()
            .find(|f| f.id == "referrer")
            .unwrap()
            .status,
        Status::Warning
    );
}
