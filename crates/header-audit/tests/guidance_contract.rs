use header_audit::{Finding, Status, evaluate, text::Language};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};

fn findings(url: &str, fields: &[(&str, &str)], stopped: bool) -> Vec<Finding> {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        headers.append(
            reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    let result = evaluate(&Url::parse(url).unwrap(), 200, &headers, stopped).unwrap();
    for finding in &result {
        for language in [Language::En, Language::Pl] {
            let text = language.text(finding.guidance_key);
            assert_ne!(text, finding.guidance_key);
            assert!(!text.is_empty());
        }
    }
    result
}

fn check(results: &[Finding], id: &str, status: Status, guidance: &str) {
    let finding = results.iter().find(|f| f.id == id).unwrap();
    assert_eq!(finding.status, status, "{id}");
    assert_eq!(finding.guidance_key, guidance, "{id}");
    let json = serde_json::to_value(finding).unwrap();
    assert_eq!(json["guidanceKey"], guidance);
}

#[test]
fn each_check_has_guidance_without_changing_its_assessment() {
    for populated in [false, true] {
        let mut fields = vec![("content-type", "text/html")];
        if populated {
            fields.extend([
                ("strict-transport-security", "max-age=31536000"),
                ("content-security-policy", "frame-ancestors 'none'"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("permissions-policy", "camera=()"),
                ("access-control-allow-origin", "*"),
                ("set-cookie", "a=b; Secure; HttpOnly; SameSite=Lax"),
                ("cross-origin-opener-policy", "same-origin"),
            ]);
        }
        let result = findings("https://example.test", &fields, false);
        assert_eq!(result.len(), header_audit::check_ids().len());
        for (id, absent, present, key) in [
            ("https", Status::Pass, Status::Pass, "guidance.https"),
            ("hsts", Status::Warning, Status::Pass, "guidance.hsts"),
            // A policy without a script directive leaves scripts open.
            ("csp", Status::Warning, Status::Warning, "guidance.csp"),
            ("nosniff", Status::Warning, Status::Pass, "guidance.nosniff"),
            ("referrer", Status::Info, Status::Pass, "guidance.referrer"),
            ("framing", Status::Warning, Status::Pass, "guidance.framing"),
            (
                "permissions",
                Status::Info,
                Status::Pass,
                "guidance.permissions",
            ),
            ("cors", Status::Info, Status::Review, "guidance.cors"),
        ] {
            check(&result, id, if populated { present } else { absent }, key);
        }
        let (status, key) = if populated {
            (Status::Pass, "guidance.isolationOpener")
        } else {
            (Status::Info, "guidance.isolationOpenerDefault")
        };
        check(&result, "isolation", status, key);
        let (status, key) = if populated {
            (Status::Pass, "guidance.cookies")
        } else {
            (Status::NotApplicable, "guidance.cookiesNone")
        };
        check(&result, "cookies", status, key);
    }
}

#[test]
fn missing_evidence_and_non_html_take_precedence_over_configuration_advice() {
    for (fields, status, key) in [
        (vec![], Status::Review, "guidance.contentType"),
        (
            vec![("content-type", "text/html"), ("content-type", "text/html")],
            Status::Review,
            "guidance.contentType",
        ),
        (
            vec![("content-type", "application/json")],
            Status::NotApplicable,
            "guidance.outsideHtml",
        ),
    ] {
        let result = findings("https://example.test", &fields, false);
        for id in ["csp", "referrer", "framing", "permissions"] {
            check(&result, id, status, key);
        }
        check(&result, "nosniff", Status::Warning, "guidance.nosniff");
        let stopped = findings("https://example.test", &fields, true);
        check(&stopped, "https", Status::Pass, "guidance.https");
        for f in stopped.iter().skip(1).filter(|f| {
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
            check(&stopped, f.id, Status::Review, "guidance.redirect");
        }
        // The redirect check reads a request of its own, which this run did not make.
        check(
            &stopped,
            "redirect",
            Status::NotApplicable,
            "guidance.redirectNotChecked",
        );
        check(
            &stopped,
            "cookies",
            Status::NotApplicable,
            "guidance.cookiesNone",
        );
        check(
            &stopped,
            "disclosure",
            Status::Pass,
            "guidance.disclosureNone",
        );
        check(
            &stopped,
            "cache",
            Status::NotApplicable,
            "guidance.cacheNoMarker",
        );
    }
}

#[test]
fn hsts_guidance_distinguishes_transport_host_and_unassessed_input() {
    for (url, key) in [
        ("http://example.test", "guidance.hstsHttp"),
        ("https://127.0.0.1", "guidance.hstsIp"),
        ("https://[::1]", "guidance.hstsIp"),
    ] {
        check(
            &findings(url, &[], false),
            "hsts",
            Status::NotApplicable,
            key,
        );
    }
    check(
        &findings(
            "https://example.test",
            &[
                ("strict-transport-security", "max-age=3600"),
                ("strict-transport-security", "max-age=0"),
            ],
            false,
        ),
        "hsts",
        Status::Review,
        "guidance.hstsInspect",
    );
    let mut long_policy = String::from("max-age=3600");
    for index in 0..64 {
        long_policy.push_str(&format!(";unknown{index}"));
    }
    check(
        &findings(
            "https://example.test",
            &[("strict-transport-security", &long_policy)],
            false,
        ),
        "hsts",
        Status::Review,
        "guidance.hstsInspect",
    );
}

#[test]
fn unassessed_framing_requires_inspection_even_with_a_deny_header() {
    for policy in ["frame-ancestors \"invalid\"".to_owned(), ";".repeat(128)] {
        check(
            &findings(
                "https://example.test",
                &[
                    ("content-type", "text/html"),
                    ("content-security-policy", &policy),
                    ("x-frame-options", "DENY"),
                ],
                false,
            ),
            "framing",
            Status::Review,
            "guidance.framingInspect",
        );
    }
}
