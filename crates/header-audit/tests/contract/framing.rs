use header_audit::{Finding, Status, evaluate};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};

fn headers(policies: &[&str], xfo: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/html"));
    for policy in policies {
        headers.append(
            "content-security-policy",
            HeaderValue::from_str(policy).unwrap(),
        );
    }
    if let Some(value) = xfo {
        headers.insert("x-frame-options", HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn framing(headers: &HeaderMap) -> Finding {
    evaluate(
        &Url::parse("https://example.test/").unwrap(),
        200,
        headers,
        false,
    )
    .unwrap()
    .into_iter()
    .find(|finding| finding.id == "framing")
    .unwrap()
}

#[test]
fn enforced_frame_ancestors_overrides_xfo_and_any_site_is_a_warning() {
    let finding = framing(&headers(&["frame-ancestors *"], Some("DENY")));
    assert_eq!(finding.status, Status::Warning);
    assert_eq!(finding.detail_key, "detail.framingCspAny");
    for (policy, status, detail) in [
        (
            "frame-ancestors 'none' *",
            Status::Warning,
            "detail.framingCspAny",
        ),
        (
            "frame-ancestors https:",
            Status::Warning,
            "detail.framingCspAny",
        ),
        (
            "frame-ancestors 'self' HTTP:",
            Status::Warning,
            "detail.framingCspAny",
        ),
        (
            "frame-ancestors 'self' https://partner.test",
            Status::Pass,
            "detail.framingCspSources",
        ),
        (
            "frame-ancestors https://*.partner.test",
            Status::Pass,
            "detail.framingCspSources",
        ),
        (
            "frame-ancestors invalid-source",
            Status::Pass,
            "detail.framingCspSources",
        ),
    ] {
        let finding = framing(&headers(&[policy], Some("SAMEORIGIN")));
        assert_eq!(finding.status, status, "{policy}");
        assert_eq!(finding.detail_key, detail, "{policy}");
    }
}

#[test]
fn unrelated_or_report_only_csp_does_not_supply_frame_protection() {
    for policies in [
        vec![],
        vec![""],
        vec!["default-src 'none'"],
        vec!["frame-src 'none'"],
        vec!["report-uri https://example.test/frame-ancestors"],
    ] {
        let mut input = headers(&policies, None);
        input.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("frame-ancestors 'none'"),
        );
        assert_eq!(framing(&input).status, Status::Warning);
        assert_eq!(framing(&input).detail_key, "detail.framingMissing");
        input.insert("x-frame-options", HeaderValue::from_static("DENY"));
        assert_eq!(framing(&input).status, Status::Pass);
        assert_eq!(framing(&input).detail_key, "detail.framing");
    }
}

#[test]
fn restrictive_csp_works_without_xfo_and_distinguishes_empty_from_absent() {
    for policy in [
        "frame-ancestors 'none'",
        "FRAME-ANCESTORS\t'NONE'",
        "frame-ancestors",
        "frame-ancestors \t ;",
    ] {
        let finding = framing(&headers(&[policy], None));
        assert_eq!(finding.status, Status::Pass);
        assert_eq!(finding.detail_key, "detail.framingCspDeny");
    }
    let finding = framing(&headers(&["frame-ancestors 'SeLf'"], None));
    assert_eq!(finding.status, Status::Pass);
    assert_eq!(finding.detail_key, "detail.framingCspSelf");
    assert_eq!(framing(&headers(&[" ; ; "], None)).status, Status::Warning);
}

#[test]
fn the_first_directive_wins_but_independent_policies_restrict_together() {
    assert_eq!(
        framing(&headers(
            &["frame-ancestors *; FRAME-ANCESTORS 'none'"],
            None
        ))
        .status,
        Status::Warning
    );
    assert_eq!(
        framing(&headers(
            &["frame-ancestors 'none'; frame-ancestors *"],
            None
        ))
        .detail_key,
        "detail.framingCspDeny"
    );
    for policies in [
        vec!["frame-ancestors *", "frame-ancestors 'none'"],
        vec!["frame-ancestors 'none'", "frame-ancestors *"],
        vec!["frame-ancestors *, frame-ancestors 'none'"],
        vec!["frame-ancestors 'none', frame-ancestors *"],
        vec!["frame-ancestors 'self'", "frame-ancestors 'none'"],
    ] {
        let finding = framing(&headers(&policies, None));
        assert_eq!(finding.status, Status::Pass);
        assert_eq!(finding.detail_key, "detail.framingCspDeny");
    }
}

#[test]
fn uncertain_or_over_budget_csp_never_falls_back_to_a_positive_xfo_result() {
    for (policy, key) in [
        (
            (vec!["default-src 'none'"; 31].join(",") + ",frame-ancestors 'none'"),
            "detail.framingCspDeny",
        ),
        (
            (vec!["default-src 'none'"; 32].join(",") + ",frame-ancestors 'none'"),
            "detail.framingCspLimited",
        ),
        (
            "frame-ancestors 'none'".to_owned() + &";".repeat(127),
            "detail.framingCspDeny",
        ),
        (
            "frame-ancestors 'none'".to_owned() + &";".repeat(128),
            "detail.framingCspLimited",
        ),
        (",".repeat(32), "detail.framingCspLimited"),
    ] {
        let finding = framing(&headers(&[&policy], Some("DENY")));
        assert_eq!(finding.detail_key, key);
        if key.ends_with("Limited") {
            assert_eq!(finding.status, Status::Review);
        }
    }
    let mut input = headers(&["frame-ancestors 'none'"], Some("DENY"));
    input.append(
        "content-security-policy",
        HeaderValue::from_bytes(b"report-uri /private-\xff").unwrap(),
    );
    let finding = framing(&input);
    assert_eq!(finding.status, Status::Review);
    assert_eq!(finding.detail_key, "detail.framingCspUncertain");
}

#[test]
fn frame_policy_never_overrides_the_document_and_redirect_scope() {
    let mut input = headers(&["frame-ancestors 'none'"], None);
    input.insert("content-type", HeaderValue::from_static("application/json"));
    assert_eq!(framing(&input).status, Status::NotApplicable);
    let findings = evaluate(
        &Url::parse("https://example.test/").unwrap(),
        302,
        &input,
        true,
    )
    .unwrap();
    let finding = findings.iter().find(|f| f.id == "framing").unwrap();
    assert_eq!(finding.status, Status::Review);
    assert_eq!(finding.detail_key, "detail.redirectStopped");
}

#[test]
fn quoted_text_cannot_be_mistaken_for_an_enforcing_policy() {
    for policy in [
        "report-uri \"/private,frame-ancestors 'none',rest\"",
        "report-uri \"/private;frame-ancestors 'none';rest\"",
        "frame-ancestors 'none'; report-uri \"/report\"",
        "frame-ancestors 'none'; invalid=name value",
        "frame-ancestors 'none'; 'unknown' value",
    ] {
        let finding = framing(&headers(&[policy], Some("DENY")));
        assert_eq!(finding.status, Status::Review);
        assert_eq!(finding.detail_key, "detail.framingCspUncertain");
    }
}
