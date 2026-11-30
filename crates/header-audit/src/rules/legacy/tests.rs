use super::*;
use XssMode::{Block, Filter, Off, Unreadable};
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

fn run(fields: &[(&str, &[u8])]) -> (Status, &'static str, Option<LegacyHeaders>) {
    let mut settings = ObservedSettings::default();
    let finding = evaluate(&headers(fields), &mut settings);
    if let Some(legacy) = &settings.legacy {
        assert!(legacy.valid(), "an audit must produce valid headers");
    }
    (finding.status, finding.detail_key, settings.legacy)
}

fn xss(modes: &[XssMode], repeated: bool) -> Option<XssProtection> {
    Some(XssProtection {
        modes: modes.to_vec(),
        repeated,
    })
}

#[test]
fn x_xss_protection_values_follow_the_documented_syntax() {
    let cases: [(&[u8], XssMode); 20] = [
        (b"0", Off),
        (b"0; mode=block", Off),
        (b"1", Filter),
        (b"1;", Filter),
        (b"1; report=/r", Filter),
        (b"1; mode=block", Block),
        (b"  1 ;\tmode = block ; ", Block),
        (b"1;MODE=Block; report=https://r.example/x", Block),
        (b"1; report=/r; mode=block", Block),
        (b"", Unreadable),
        (b"2", Unreadable),
        (b"00", Unreadable),
        (b"1 mode=block", Unreadable),
        (b"1; mode", Unreadable),
        (b"1; mode=allow", Unreadable),
        (b"1; report=", Unreadable),
        (b"1; foo=bar", Unreadable),
        // Browsers join repeated fields like this before reading them.
        (b"1; mode=block, 1", Unreadable),
        (b"1; mode=bl\xc3\xb6ck", Unreadable),
        (b"on", Unreadable),
    ];
    for (value, mode) in cases {
        let (status, detail, legacy) = run(&[("x-xss-protection", value)]);
        let shown = String::from_utf8_lossy(value);
        assert_eq!(
            legacy,
            Some(LegacyHeaders {
                headers: vec![LegacyHeader::XssProtection],
                xss_protection: xss(&[mode], false),
            }),
            "{shown}"
        );
        let expected = if mode == Off {
            (Status::Pass, "detail.legacyXssOff")
        } else {
            (Status::Review, "detail.legacyXss")
        };
        assert_eq!((status, detail), expected, "{shown}");
    }
}

#[test]
fn the_result_follows_the_headers_the_final_response_sends() {
    use LegacyHeader::{ExpectCt, FeaturePolicy, PublicKeyPins, PublicKeyPinsReportOnly};
    const XSS: LegacyHeader = LegacyHeader::XssProtection;
    type Case = (
        &'static [(&'static str, &'static [u8])],
        Status,
        &'static str,
        Option<(Vec<LegacyHeader>, Option<XssProtection>)>,
    );
    let cases: [Case; 10] = [
        (&[], Status::Pass, "detail.legacyNone", None),
        (
            // Neither is on the list, and Pragma belongs to the cache check.
            &[("pragma", b"no-cache"), ("x-frame-options", b"DENY")],
            Status::Pass,
            "detail.legacyNone",
            None,
        ),
        (
            // A server configured in two places: two settings and Expect-CT.
            &[
                ("x-xss-protection", b"1; mode=block"),
                ("expect-ct", b"max-age=7776000, enforce"),
                ("x-xss-protection", b"1"),
            ],
            Status::Review,
            "detail.legacyXss",
            Some((vec![XSS, ExpectCt], xss(&[Block, Filter], true))),
        ),
        (
            &[("x-xss-protection", b"0"), ("x-xss-protection", b"0")],
            Status::Pass,
            "detail.legacyXssOff",
            Some((vec![XSS], xss(&[Off], true))),
        ),
        (
            &[("x-xss-protection", b"0"), ("x-xss-protection", b"1")],
            Status::Review,
            "detail.legacyXss",
            Some((vec![XSS], xss(&[Off, Filter], true))),
        ),
        (
            &[
                ("x-xss-protection", b"0"),
                ("feature-policy", b"camera 'none'"),
            ],
            Status::Info,
            "detail.legacyUnused",
            Some((vec![XSS, FeaturePolicy], xss(&[Off], false))),
        ),
        (
            &[("expect-ct", b"max-age=0")],
            Status::Info,
            "detail.legacyUnused",
            Some((vec![ExpectCt], None)),
        ),
        (
            &[("public-key-pins-report-only", b"pin-sha256=\"x\"")],
            Status::Info,
            "detail.legacyUnused",
            Some((vec![PublicKeyPinsReportOnly], None)),
        ),
        (
            &[("Public-Key-Pins", b""), ("FEATURE-POLICY", b"")],
            Status::Info,
            "detail.legacyUnused",
            Some((vec![PublicKeyPins, FeaturePolicy], None)),
        ),
        (
            // The report order is fixed, whatever order the server used.
            &[
                ("feature-policy", b"geolocation 'none'"),
                ("expect-ct", b"max-age=0"),
                ("public-key-pins-report-only", b"pin-sha256=\"x\""),
                ("public-key-pins", b"pin-sha256=\"x\"; max-age=60"),
                ("x-xss-protection", b"1; mode=block"),
            ],
            Status::Review,
            "detail.legacyXss",
            Some((LegacyHeader::ALL.to_vec(), xss(&[Block], false))),
        ),
    ];
    for (fields, status, detail, expected) in cases {
        let expected = expected.map(|(headers, xss_protection)| LegacyHeaders {
            headers,
            xss_protection,
        });
        assert_eq!(run(fields), (status, detail, expected), "{fields:?}");
    }
}

#[test]
fn reports_keep_names_and_settings_but_never_values() {
    let (_, _, legacy) = run(&[
        (
            "x-xss-protection",
            b"1; mode=block; report=https://internal.example/r",
        ),
        ("x-xss-protection", b"1"),
        (
            "expect-ct",
            b"max-age=60, report-uri=\"https://internal.example/ct\"",
        ),
    ]);
    let json = serde_json::to_string(&legacy).unwrap();
    assert_eq!(
        json,
        r#"{"headers":["X-XSS-Protection","Expect-CT"],"xssProtection":{"modes":["block","filter"],"repeated":true}}"#
    );
    assert_eq!(
        serde_json::from_str::<Option<LegacyHeaders>>(&json).unwrap(),
        legacy
    );
    let (_, _, legacy) = run(&[("expect-ct", b"max-age=60")]);
    assert_eq!(
        serde_json::to_string(&legacy).unwrap(),
        r#"{"headers":["Expect-CT"]}"#
    );
}

#[test]
fn the_validator_accepts_only_what_an_audit_can_write() {
    // The import contract and the desktop validator read the same file.
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../tests/fixtures/legacy-headers.json")).unwrap();
    assert!(cases.iter().filter(|case| case["valid"] == false).count() >= 19);
    for case in cases {
        let read = serde_json::from_value::<LegacyHeaders>(case["legacy"].clone());
        assert_eq!(
            read.is_ok_and(|legacy| legacy.valid()),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn rows_name_each_header_with_what_it_does() {
    let (_, _, legacy) = run(&[
        ("x-xss-protection", b"1; mode=block"),
        ("x-xss-protection", b"1"),
        ("feature-policy", b"camera 'none'"),
    ]);
    let legacy = legacy.unwrap();
    for language in [Language::En, Language::Pl] {
        let t = |key| language.text(key).to_owned();
        assert_eq!(
            legacy.display_rows(language),
            [
                (
                    "X-XSS-Protection".to_owned(),
                    [
                        t("legacy.xss.block"),
                        t("legacy.xss.filter"),
                        t("legacy.xss.repeated"),
                        t("legacy.xss.browsers"),
                    ]
                    .join("\n"),
                ),
                ("Feature-Policy".to_owned(), t("legacy.featurePolicy")),
            ]
        );
    }
    for header in LegacyHeader::ALL {
        assert_ne!(Language::En.text(header.key()), header.key());
        assert_ne!(Language::Pl.text(header.key()), header.key());
    }
}
