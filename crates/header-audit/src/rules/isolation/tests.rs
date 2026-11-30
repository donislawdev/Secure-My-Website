use super::*;
use IsolationDeclaration::{Missing, Repeated, Unrecognized, Value};
use IsolationHeader::{Embedder, EmbedderReportOnly, Opener, OpenerReportOnly, Resource};
use IsolationValue::*;
use reqwest::header::{HeaderName, HeaderValue};

fn headers(fields: &[(&str, &[u8])]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value).unwrap(),
        );
    }
    map
}

fn run(
    url: &str,
    document: DocumentType,
    fields: &[(&str, &[u8])],
) -> (Status, &'static str, IsolationPolicies) {
    let mut settings = ObservedSettings::default();
    let finding = evaluate(
        &Url::parse(url).unwrap(),
        document,
        &headers(fields),
        &mut settings,
    );
    assert_eq!(finding.id, "isolation");
    let policies = settings
        .isolation
        .expect("every assessed response is recorded");
    assert!(policies.valid(), "an audit must produce valid policies");
    (finding.status, finding.detail_key, policies)
}

#[test]
fn each_header_is_read_the_way_browsers_read_it() {
    type Case = (
        IsolationHeader,
        &'static [&'static [u8]],
        IsolationDeclaration,
    );
    let cases: [Case; 34] = [
        (Opener, &[], Missing),
        (Opener, &[b"same-origin"], Value(SameOrigin)),
        (
            Opener,
            &[b"same-origin-allow-popups"],
            Value(SameOriginAllowPopups),
        ),
        (
            Opener,
            &[b"noopener-allow-popups"],
            Value(NoopenerAllowPopups),
        ),
        (Opener, &[b"unsafe-none"], Value(UnsafeNone)),
        (
            Opener,
            &[b"same-origin; report-to=\"coop\""],
            Value(SameOrigin),
        ),
        (Opener, &[b" \tsame-origin\t "], Value(SameOrigin)),
        // A string, another spelling, a list and broken syntax are not a token
        // the header accepts.
        (Opener, &[b"\"same-origin\""], Unrecognized),
        (Opener, &[b"Same-Origin"], Unrecognized),
        (Opener, &[b"same-origin, same-origin"], Unrecognized),
        (Opener, &[b""], Unrecognized),
        (Opener, &[b"same-origin;"], Unrecognized),
        (Opener, &[b"same-origin;report-to=@1"], Unrecognized),
        (Opener, &[b"require-corp"], Unrecognized),
        (Opener, &[b"same-orig\xc3\xadn"], Unrecognized),
        // Browsers join the fields into one value, even identical ones.
        (Opener, &[b"same-origin", b"same-origin"], Repeated),
        (OpenerReportOnly, &[b"same-origin"], Value(SameOrigin)),
        // HTML defines no Report-Only form of this value.
        (OpenerReportOnly, &[b"noopener-allow-popups"], Unrecognized),
        (Embedder, &[b"require-corp"], Value(RequireCorp)),
        (Embedder, &[b"credentialless"], Value(Credentialless)),
        (Embedder, &[b"unsafe-none"], Value(UnsafeNone)),
        (
            Embedder,
            &[b"require-corp;report-to=\"coep\""],
            Value(RequireCorp),
        ),
        (Embedder, &[b"same-origin"], Unrecognized),
        (Embedder, &[b"require-corp", b"require-corp"], Repeated),
        (
            EmbedderReportOnly,
            &[b"credentialless"],
            Value(Credentialless),
        ),
        (Resource, &[b"same-origin"], Value(SameOrigin)),
        (Resource, &[b"same-site"], Value(SameSite)),
        (Resource, &[b" cross-origin\t"], Value(CrossOrigin)),
        // Fetch compares the whole value, so parameters and quotes do not match.
        (Resource, &[b"Same-Site"], Unrecognized),
        (Resource, &[b"\"same-site\""], Unrecognized),
        (Resource, &[b"same-site; x=1"], Unrecognized),
        (Resource, &[b"same-site, same-origin"], Unrecognized),
        (Resource, &[b""], Unrecognized),
        (Resource, &[b"same-site", b"same-site"], Repeated),
    ];
    for (header, values, expected) in cases {
        let fields: Vec<(&str, &[u8])> =
            values.iter().map(|value| (header.name(), *value)).collect();
        let (_, _, policies) = run("https://example.test", DocumentType::Html, &fields);
        let shown: Vec<_> = values.iter().map(|v| String::from_utf8_lossy(v)).collect();
        assert_eq!(
            policies.declaration(header),
            expected,
            "{} {shown:?}",
            header.name()
        );
        for other in IsolationHeader::ALL
            .into_iter()
            .filter(|other| *other != header)
        {
            assert_eq!(policies.declaration(other), Missing, "{}", other.name());
        }
    }
}

#[test]
fn a_secure_context_is_https_or_localhost() {
    for (url, secure) in [
        ("https://example.test/", true),
        ("https://192.0.2.1/", true),
        ("http://example.test/", false),
        ("http://192.168.1.2:8080/", false),
        ("http://localhost:8080/", true),
        ("http://LOCALHOST./", true),
        ("http://app.localhost/", true),
        ("http://localhost.example/", false),
        ("http://127.0.0.1/", true),
        ("http://127.8.9.10/", true),
        ("http://[::1]:3000/", true),
        ("http://[::ffff:127.0.0.1]/", false),
    ] {
        let (_, _, policies) = run(url, DocumentType::Html, &[]);
        assert_eq!(policies.secure_context, secure, "{url}");
    }
}

#[test]
fn the_result_follows_the_response_type_and_what_browsers_apply() {
    const COOP: &str = "cross-origin-opener-policy";
    const COOP_RO: &str = "cross-origin-opener-policy-report-only";
    const COEP: &str = "cross-origin-embedder-policy";
    const COEP_RO: &str = "cross-origin-embedder-policy-report-only";
    const CORP: &str = "cross-origin-resource-policy";
    const HTTPS: &str = "https://example.test/";
    const HTTP: &str = "http://example.test/";
    use DocumentType::{Html, NoDocument, Other, Unknown};
    type Case = (
        &'static str,
        DocumentType,
        &'static [(&'static str, &'static [u8])],
        Status,
        &'static str,
    );
    let cases: [Case; 30] = [
        (
            HTTPS,
            Html,
            &[],
            Status::Info,
            "detail.isolationOpenerDefault",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"unsafe-none")],
            Status::Info,
            "detail.isolationOpenerDefault",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin")],
            Status::Pass,
            "detail.isolationOpener",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin-allow-popups")],
            Status::Pass,
            "detail.isolationOpener",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"noopener-allow-popups")],
            Status::Pass,
            "detail.isolationOpener",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin"), (COEP, b"require-corp")],
            Status::Pass,
            "detail.isolationIsolated",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin"), (COEP, b"credentialless")],
            Status::Pass,
            "detail.isolationIsolated",
        ),
        // Only same-origin isolates, and Report-Only applies nothing.
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin-allow-popups"), (COEP, b"require-corp")],
            Status::Pass,
            "detail.isolationOpener",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin"), (COEP_RO, b"require-corp")],
            Status::Pass,
            "detail.isolationOpener",
        ),
        (
            HTTPS,
            Html,
            &[(COEP, b"require-corp")],
            Status::Info,
            "detail.isolationOpenerDefault",
        ),
        (
            HTTPS,
            Html,
            &[(COOP_RO, b"same-origin")],
            Status::Info,
            "detail.isolationOpenerDefault",
        ),
        (
            HTTPS,
            Html,
            &[(CORP, b"same-origin")],
            Status::Info,
            "detail.isolationOpenerDefault",
        ),
        // A declaration browsers ignore outranks the policies they apply.
        (
            HTTPS,
            Html,
            &[(COOP, b"Same-Origin")],
            Status::Review,
            "detail.isolationIgnored",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin"), (COOP, b"same-origin")],
            Status::Review,
            "detail.isolationIgnored",
        ),
        (
            HTTPS,
            Html,
            &[
                (COOP, b"same-origin"),
                (COEP, b"require-corp"),
                (CORP, b"Same-Site"),
            ],
            Status::Review,
            "detail.isolationIgnored",
        ),
        (
            HTTPS,
            Html,
            &[(COOP, b"same-origin"), (COOP_RO, b"noopener-allow-popups")],
            Status::Review,
            "detail.isolationIgnored",
        ),
        (
            HTTPS,
            Html,
            &[(COEP_RO, b"require-corp, credentialless")],
            Status::Review,
            "detail.isolationIgnored",
        ),
        // Without a secure context the opener and embedder policies do nothing.
        (
            HTTP,
            Html,
            &[(COOP, b"same-origin")],
            Status::Review,
            "detail.isolationIgnored",
        ),
        (
            HTTP,
            Html,
            &[(COEP_RO, b"credentialless")],
            Status::Review,
            "detail.isolationIgnored",
        ),
        (
            HTTP,
            Html,
            &[(COOP, b"unsafe-none"), (COEP, b"unsafe-none")],
            Status::Info,
            "detail.isolationOpenerDefault",
        ),
        (
            HTTP,
            Html,
            &[(CORP, b"same-origin")],
            Status::Info,
            "detail.isolationOpenerDefault",
        ),
        (
            "http://localhost:8080/",
            Html,
            &[(COOP, b"same-origin"), (COEP, b"require-corp")],
            Status::Pass,
            "detail.isolationIsolated",
        ),
        // Other responses are judged by the resource policy alone.
        (
            HTTPS,
            Other,
            &[],
            Status::Info,
            "detail.isolationResourceOpen",
        ),
        (
            HTTPS,
            Other,
            &[(CORP, b"cross-origin")],
            Status::Info,
            "detail.isolationResourceOpen",
        ),
        (
            HTTPS,
            Other,
            &[(CORP, b"same-site")],
            Status::Pass,
            "detail.isolationResource",
        ),
        (
            HTTP,
            Other,
            &[
                (CORP, b"same-origin"),
                (COOP, b"same-origin"),
                (COEP, b"bogus"),
            ],
            Status::Pass,
            "detail.isolationResource",
        ),
        (
            HTTPS,
            Other,
            &[(CORP, b"same-origin"), (CORP, b"same-origin")],
            Status::Review,
            "detail.isolationIgnored",
        ),
        (
            HTTPS,
            Unknown,
            &[],
            Status::Review,
            "detail.isolationTypeUncertain",
        ),
        (
            HTTPS,
            Unknown,
            &[(COOP, b"same-origin"), (CORP, b"same-origin")],
            Status::Review,
            "detail.isolationTypeUncertain",
        ),
        (
            HTTPS,
            NoDocument,
            &[(CORP, b"same-origin")],
            Status::NotApplicable,
            "detail.isolationNoDocument",
        ),
    ];
    for (url, document, fields, status, detail) in cases {
        let (found, key, _) = run(url, document, fields);
        assert_eq!((found, key), (status, detail), "{url} {fields:?}");
    }
}

#[test]
fn reports_keep_classes_and_values_but_no_parameters() {
    let (_, _, policies) = run(
        "https://example.test",
        DocumentType::Html,
        &[
            (
                "cross-origin-opener-policy",
                b"same-origin; report-to=\"internal-endpoint\"",
            ),
            ("cross-origin-resource-policy", b"same-site"),
            ("cross-origin-resource-policy", b"same-site"),
        ],
    );
    let json = serde_json::to_string(&policies).unwrap();
    assert_eq!(
        json,
        r#"{"opener":{"value":"same-origin"},"openerReportOnly":"missing","embedder":"missing","embedderReportOnly":"missing","resource":"repeated","secureContext":true}"#
    );
    assert_eq!(
        serde_json::from_str::<IsolationPolicies>(&json).unwrap(),
        policies
    );
}

#[test]
fn the_validator_accepts_only_what_an_audit_can_write() {
    // The import contract and the desktop validator read the same file.
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/isolation-policies.json"
    ))
    .unwrap();
    assert!(cases.iter().filter(|case| case["valid"] == false).count() >= 16);
    for case in cases {
        let read = serde_json::from_value::<IsolationPolicies>(case["isolation"].clone());
        assert_eq!(
            read.is_ok_and(|policies| policies.valid()),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn rows_name_each_header_with_what_it_does() {
    let (_, _, policies) = run(
        "http://example.test",
        DocumentType::Html,
        &[
            ("cross-origin-opener-policy", b"same-origin"),
            ("cross-origin-opener-policy-report-only", b"bogus"),
            ("cross-origin-embedder-policy-report-only", b"unsafe-none"),
            ("cross-origin-resource-policy", b"same-site"),
        ],
    );
    for language in [Language::En, Language::Pl] {
        let t = |key: &str| language.text(key).to_owned();
        let row = |header: IsolationHeader, keys: &[&str]| {
            (
                header.name().to_owned(),
                keys.iter().map(|key| t(key)).collect::<Vec<_>>().join("\n"),
            )
        };
        assert_eq!(
            policies.display_rows(language),
            [
                // The policy browsers would apply over HTTPS is ignored here.
                row(
                    Opener,
                    &["isolation.opener.sameOrigin", "isolation.insecure"]
                ),
                row(
                    OpenerReportOnly,
                    &["isolation.reportOnly", "isolation.unrecognized"],
                ),
                row(Embedder, &["isolation.embedder.missing"]),
                // Unsafe-none is the default either way.
                row(
                    EmbedderReportOnly,
                    &["isolation.reportOnly", "isolation.embedder.unsafeNone"],
                ),
                row(Resource, &["isolation.resource.sameSite"]),
            ]
        );
        // Report-Only rows appear only when the response sent them.
        let (_, _, none) = run("https://example.test", DocumentType::Html, &[]);
        assert_eq!(
            none.display_rows(language),
            [
                row(Opener, &["isolation.opener.missing"]),
                row(Embedder, &["isolation.embedder.missing"]),
                row(Resource, &["isolation.resource.missing"]),
            ]
        );
    }
    let mut keys = vec![
        "isolation.scope",
        "isolation.reportOnly",
        "isolation.repeated",
        "isolation.unrecognized",
        "isolation.insecure",
    ];
    for header in IsolationHeader::ALL {
        keys.push(header.missing_key());
        keys.extend(header.values().iter().map(|value| header.value_key(*value)));
    }
    for key in keys {
        assert_ne!(Language::En.text(key), key);
        assert_ne!(Language::Pl.text(key), key);
    }
}
