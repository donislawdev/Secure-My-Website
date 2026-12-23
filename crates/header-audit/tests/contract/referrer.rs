use header_audit::{Finding, Status, evaluate};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};

/// Builds the fields from bytes, as a server sends them. String conversion rejects
/// non-ASCII text, which a server may still send and some cases need.
fn headers(values: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/html"));
    for value in values {
        headers.append(
            "referrer-policy",
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
    headers
}

fn referrer(headers: &HeaderMap) -> Finding {
    evaluate(
        &Url::parse("https://example.test/").unwrap(),
        200,
        headers,
        false,
    )
    .unwrap()
    .into_iter()
    .find(|finding| finding.id == "referrer")
    .unwrap()
}

#[test]
fn the_last_recognized_policy_wins_in_both_directions() {
    let strict = referrer(&headers(&["unsafe-url, no-referrer"]));
    assert_eq!(strict.status, Status::Pass);
    assert_eq!(strict.detail_key, "detail.referrerNoReferrer");
    let permissive = referrer(&headers(&["no-referrer, unsafe-url"]));
    assert_eq!(permissive.status, Status::Warning);
    assert_eq!(permissive.detail_key, "detail.referrerUnsafeUrl");
}

#[test]
fn all_standard_policies_have_specific_outcomes() {
    for (policy, status, detail) in [
        ("no-referrer", Status::Pass, "detail.referrerNoReferrer"),
        ("same-origin", Status::Pass, "detail.referrerSameOrigin"),
        ("strict-origin", Status::Pass, "detail.referrerStrictOrigin"),
        (
            "strict-origin-when-cross-origin",
            Status::Pass,
            "detail.referrerStrictOriginCrossOrigin",
        ),
        ("origin", Status::Review, "detail.referrerOrigin"),
        (
            "origin-when-cross-origin",
            Status::Review,
            "detail.referrerOriginCrossOrigin",
        ),
        ("unsafe-url", Status::Warning, "detail.referrerUnsafeUrl"),
        (
            "no-referrer-when-downgrade",
            Status::Warning,
            "detail.referrerWhenDowngrade",
        ),
    ] {
        let result = referrer(&headers(&[policy]));
        assert_eq!(
            (result.status, result.detail_key),
            (status, detail),
            "{policy}"
        );
    }
}

#[test]
fn unknown_and_empty_list_members_preserve_the_last_recognized_policy() {
    for value in [
        "future-policy, \tno-referrer , ",
        ",no-referrer, future-policy",
        "unsafe-url, no-referrer, future-policy,,",
        "no-referrer, no-referrer",
    ] {
        let result = referrer(&headers(&[value]));
        assert_eq!(result.status, Status::Pass, "{value}");
        assert_eq!(result.detail_key, "detail.referrerNoReferrer");
    }
    let missing = referrer(&headers(&[]));
    assert_eq!(missing.status, Status::Info);
    assert_eq!(missing.detail_key, "detail.referrerMissing");
    for value in [
        "",
        " \t",
        ",,",
        "future-policy",
        "future-policy,other-policy",
    ] {
        let result = referrer(&headers(&[value]));
        assert_eq!(result.status, Status::Review, "{value}");
        assert_eq!(result.detail_key, "detail.referrerUnrecognized");
    }
}

#[test]
fn repeated_fields_never_masquerade_as_missing_or_assume_wire_order() {
    for values in [
        ["no-referrer", "unsafe-url"],
        ["unsafe-url", "no-referrer"],
        ["no-referrer", "no-referrer"],
        ["", "no-referrer"],
        ["future-policy", ""],
    ] {
        let result = referrer(&headers(&values));
        assert_eq!(result.status, Status::Review);
        assert_eq!(result.detail_key, "detail.referrerRepeated");
    }
}

#[test]
fn noncanonical_or_unsupported_input_cannot_produce_a_positive_fallback() {
    for value in [
        "NO-REFERRER",
        "no-referrer, UNSAFE-URL",
        "no-referrer unsafe-url",
        "no-referrer; unsafe-url",
        "no-referrer, \"unsafe-url\"",
        "\"private-canary,no-referrer",
        "no-referrer, future-policy=private-canary",
        "no-referrer, \u{00a0}",
    ] {
        let result = referrer(&headers(&[value]));
        assert_eq!(result.status, Status::Review, "{value}");
        assert_eq!(result.detail_key, "detail.referrerUnsupported");
    }
    let mut input = headers(&[]);
    input.insert(
        "referrer-policy",
        HeaderValue::from_bytes(b"no-referrer,\xff").unwrap(),
    );
    assert_eq!(referrer(&input).detail_key, "detail.referrerUnsupported");
}

#[test]
fn the_token_budget_includes_empty_segments_after_a_recognized_policy() {
    let boundary = format!("no-referrer{}", ",".repeat(31));
    assert_eq!(referrer(&headers(&[&boundary])).status, Status::Pass);
    for over_limit in [
        format!("{boundary},"),
        format!("{},no-referrer", ",".repeat(31)),
    ] {
        let result = referrer(&headers(&[&over_limit]));
        assert_eq!(result.status, Status::Review);
        assert_eq!(result.detail_key, "detail.referrerLimited");
    }
    let oversized = "x".repeat(16_385);
    assert_eq!(
        evaluate(
            &Url::parse("https://example.test/").unwrap(),
            200,
            &headers(&[&oversized]),
            false
        )
        .unwrap_err(),
        header_audit::AuditError::HeadersLimit
    );
}

#[test]
fn document_and_redirect_qualification_still_precedes_policy_assessment() {
    let mut input = headers(&["unsafe-url"]);
    input.insert("content-type", HeaderValue::from_static("application/json"));
    assert_eq!(referrer(&input).status, Status::NotApplicable);
    let findings = evaluate(
        &Url::parse("https://example.test/").unwrap(),
        302,
        &input,
        true,
    )
    .unwrap();
    let result = findings
        .iter()
        .find(|finding| finding.id == "referrer")
        .unwrap();
    assert_eq!(result.status, Status::Review);
    assert_eq!(result.detail_key, "detail.redirectStopped");
}
