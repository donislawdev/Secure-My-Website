use super::*;
use reqwest::header::HeaderValue;

fn nonces(policies: &[&str]) -> Vec<String> {
    let mut headers = HeaderMap::new();
    for policy in policies {
        headers.append(
            "content-security-policy",
            HeaderValue::from_str(policy).unwrap(),
        );
    }
    script_nonces(&headers)
}

#[test]
fn only_the_nonces_scripts_are_trusted_by_are_collected() {
    for (policies, expected) in [
        (&["script-src 'nonce-a' 'self'"][..], &["'nonce-a'"][..]),
        (
            &["SCRIPT-SRC-ELEM 'NONCE-a'; default-src 'nonce-b'"],
            &["'NONCE-a'", "'nonce-b'"],
        ),
        // One answer that repeats its own nonce, as it has to.
        (
            &[
                "script-src 'nonce-a'; script-src-elem 'nonce-a'",
                "script-src 'nonce-a', default-src 'nonce-a'",
            ],
            &["'nonce-a'"],
        ),
        (&["style-src 'nonce-a'", "img-src 'nonce-b'"], &[]),
        (&["script-src 'sha256-YWJj' 'self' nonce-a 'nonce-'"], &[]),
        (&[], &[]),
    ] {
        assert_eq!(nonces(policies), expected, "{policies:?}");
    }
}

#[test]
fn a_nonce_that_comes_back_in_another_answer_is_a_warning() {
    let page = |nonce: &str| nonces(&[&format!("script-src 'nonce-{nonce}'; base-uri 'none'")]);
    for (answers, repeats) in [
        (vec![page("a"), page("a")], true),
        (vec![page("a"), page("b"), page("c"), page("b")], true),
        (vec![page("a"), page("b"), page("A")], false),
        (vec![page("a")], false),
        (vec![], false),
    ] {
        let mut seen = answers.concat();
        assert_eq!(crate::has_a_repeat(&mut seen), repeats, "{answers:?}");
    }
}

#[test]
fn a_repeated_nonce_never_hides_a_warning_that_says_more() {
    for (status, detail, expected) in [
        (
            Status::Pass,
            "detail.cspScriptSources",
            "detail.cspNonceRepeated",
        ),
        (
            Status::Review,
            "detail.cspBaseUri",
            "detail.cspNonceRepeated",
        ),
        (
            Status::Warning,
            "detail.cspBroadSources",
            "detail.cspBroadSources",
        ),
    ] {
        let mut findings = [
            finding("https", Status::Pass, "detail.https"),
            finding("csp", status, detail),
        ];
        apply_repeated_nonce(&mut findings);
        assert_eq!(findings[0].detail_key, "detail.https");
        assert_eq!(
            (findings[1].status, findings[1].detail_key),
            (Status::Warning, expected)
        );
    }
}
