use super::*;
use crate::{
    Report,
    auth::RequestAuthentication,
    comparison::compare_scans,
    scan::{SCHEMA_VERSION, ScanEntry, ScanOutcome},
};
use serde_json::Value;

/// Cases the desktop app judges the same way, read by its own test as well.
const CASES: &str = include_str!("../../tests/fixtures/accepted-warnings.json");

fn cases() -> Value {
    serde_json::from_str(CASES).unwrap()
}

fn strings(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

fn input(check: &str, detail: &str, address: Option<&str>) -> AcceptedWarningInput {
    AcceptedWarningInput {
        check: check.into(),
        detail: detail.into(),
        address: address.map(Into::into),
        reason: "Known and planned.".into(),
        last_day: None,
    }
}

fn date(text: &str) -> Date {
    parse_date(text).unwrap()
}

fn finding(check: &str, status: Status, detail: &str) -> Finding {
    Finding {
        id: check_ids().iter().copied().find(|id| *id == check).unwrap(),
        status,
        title_key: "check.https",
        detail_key: resource_key(detail, "detail.").unwrap(),
        guidance_key: "guidance.https",
    }
}

fn report(findings: Vec<Finding>) -> Report {
    Report {
        settings: Default::default(),
        http_version: None,
        http3_probe: crate::protocol::Http3Probe::NotTested,
        authentication: RequestAuthentication::None,
        origin: "https://shop.test".into(),
        http_status: 200,
        redirects_followed: 0,
        redirect_stopped: false,
        header_count: 0,
        elapsed_ms: 1,
        findings,
    }
}

fn scan(entries: Vec<(&str, Option<Vec<Finding>>)>) -> ScanRun {
    ScanRun {
        schema_version: SCHEMA_VERSION,
        authentication: RequestAuthentication::None,
        entries: entries
            .into_iter()
            .map(|(address, findings)| ScanEntry {
                address: address.into(),
                outcome: match findings {
                    Some(findings) => ScanOutcome::Report(Box::new(report(findings))),
                    None => ScanOutcome::Failure(crate::InspectionFailure::from("error.timeout")),
                },
            })
            .collect(),
    }
}

#[test]
fn the_shared_cases_are_judged_as_the_desktop_app_judges_them() {
    let cases = cases();
    let pages = strings(&cases["pages"]);
    let inputs: Vec<AcceptedWarningInput> =
        serde_json::from_value(cases["accepted"].clone()).unwrap();
    let accepted = AcceptedWarnings::new(&inputs, &pages).unwrap();
    let judge = accepted.on(date(cases["today"].as_str().unwrap()));
    for case in cases["judgements"].as_array().unwrap() {
        let status: Status = serde_json::from_value(case["status"].clone()).unwrap();
        let finding = finding(
            case["check"].as_str().unwrap(),
            status,
            case["detail"].as_str().unwrap(),
        );
        let found = judge
            .judge(case["page"].as_str().unwrap(), &finding)
            .map(|judgement| {
                let verdict = match judgement.verdict {
                    Verdict::Accepted => "accepted",
                    Verdict::Ended => "ended",
                };
                serde_json::json!({"index": judgement.index, "verdict": verdict})
            })
            .unwrap_or(Value::Null);
        assert_eq!(found, case["expect"], "{}", case["name"]);
    }
}

#[test]
fn reasons_and_last_days_follow_the_shared_rules() {
    let cases = cases();
    for reason in strings(&cases["reasons"]["valid"]) {
        assert!(valid_reason(reason.trim()), "{reason:?}");
    }
    for reason in strings(&cases["reasons"]["invalid"]) {
        assert!(!valid_reason(reason.trim()), "{reason:?}");
    }
    assert!(valid_reason(&"x".repeat(MAX_REASON_CHARS)));
    assert!(valid_reason(&"\u{6771}".repeat(MAX_REASON_CHARS)));
    assert!(!valid_reason(&"x".repeat(MAX_REASON_CHARS + 1)));
    for text in strings(&cases["dates"]["valid"]) {
        let parsed = parse_date(&text).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(date_text(parsed), text);
    }
    for text in strings(&cases["dates"]["invalid"]) {
        assert_eq!(parse_date(&text), None, "{text:?}");
    }
}

#[test]
fn every_rejected_accepted_warning_names_what_is_wrong() {
    let pages = [
        "https://shop.test/".to_owned(),
        "https://shop.test/a".to_owned(),
    ];
    let value =
        |name: &str, index| ProjectError::setting("error.projectValue", name).in_accepted(index);
    let reason = |text: &str| AcceptedWarningInput {
        reason: text.into(),
        ..input("hsts", "detail.hstsMissing", None)
    };
    let last_day = |text: &str| AcceptedWarningInput {
        last_day: Some(text.into()),
        ..input("hsts", "detail.hstsMissing", None)
    };
    let overlap = |index, first| {
        ProjectError {
            first: Some(first),
            ..ProjectError::from("error.acceptedOverlap")
        }
        .in_accepted(index)
    };
    let ok = input("csp", "detail.cspInline", None);
    let cases: Vec<(Vec<AcceptedWarningInput>, ProjectError)> = vec![
        (
            vec![ok.clone(), input("HSTS", "detail.hstsMissing", None)],
            value("check", 1),
        ),
        (
            vec![input("hsts", "detail.notThere", None)],
            value("detail", 0),
        ),
        (vec![input("hsts", "check.hsts", None)], value("detail", 0)),
        (
            vec![input(
                "hsts",
                "detail.hstsMissing",
                Some("https://shop.test/b"),
            )],
            ProjectError::from("error.acceptedAddress").in_accepted(0),
        ),
        (
            vec![input(
                "hsts",
                "detail.hstsMissing",
                Some("https://shop.test/a?x=1"),
            )],
            ProjectError::from("error.acceptedAddress").in_accepted(0),
        ),
        (
            vec![input(
                "hsts",
                "detail.hstsMissing",
                Some("ftp://shop.test/a"),
            )],
            ProjectError::from("error.acceptedAddress").in_accepted(0),
        ),
        (vec![reason("  ")], value("reason", 0)),
        (vec![reason("a\u{1b}[31m")], value("reason", 0)),
        (vec![last_day("2027-02-29")], value("lastDay", 0)),
        (
            vec![
                input("hsts", "detail.hstsMissing", Some("shop.test/a")),
                ok.clone(),
                input("hsts", "detail.hstsMissing", Some("https://shop.test/a")),
            ],
            overlap(2, 0),
        ),
        (
            vec![
                input("hsts", "detail.hstsMissing", Some("https://shop.test/a")),
                input("hsts", "detail.hstsMissing", None),
            ],
            overlap(1, 0),
        ),
        (
            vec![
                input("hsts", "detail.hstsMissing", None),
                input("hsts", "detail.hstsMissing", Some("https://shop.test/")),
            ],
            overlap(1, 0),
        ),
        (
            vec![ok; MAX_ACCEPTED_WARNINGS + 1],
            ProjectError::setting("error.projectValue", "acceptedWarnings"),
        ),
    ];
    for (inputs, expected) in cases {
        assert_eq!(AcceptedWarnings::new(&inputs, &pages), Err(expected));
    }
    // One warning on different pages, or different warnings on one page, do not overlap.
    let accepted = AcceptedWarnings::new(
        &[
            input("hsts", "detail.hstsMissing", Some("https://shop.test/")),
            input("hsts", "detail.hstsMissing", Some("SHOP.test/a#top")),
            input("hsts", "detail.hstsInvalid", None),
            input("csp", "detail.hstsMissing", None),
        ],
        &pages,
    )
    .unwrap();
    // The address is kept as a report names the page.
    assert_eq!(
        accepted.as_slice()[1].address(),
        Some("https://shop.test/a")
    );
    let trimmed = AcceptedWarnings::new(&[reason("  Known.  ")], &pages).unwrap();
    assert_eq!(trimmed.as_slice()[0].reason(), "Known.");
}

#[test]
fn a_review_counts_accepted_ended_and_unused_warnings() {
    use Status::*;
    let pages = [
        "https://shop.test/".to_owned(),
        "https://shop.test/a".to_owned(),
        "https://shop.test/down".to_owned(),
    ];
    let ended = AcceptedWarningInput {
        last_day: Some("2026-11-30".into()),
        ..input("csp", "detail.cspInline", None)
    };
    let accepted = AcceptedWarnings::new(
        &[
            input("hsts", "detail.hstsMissing", None),
            ended,
            input(
                "framing",
                "detail.framingMissing",
                Some("https://shop.test/a"),
            ),
            input(
                "nosniff",
                "detail.nosniffMissing",
                Some("https://shop.test/down"),
            ),
        ],
        &pages,
    )
    .unwrap();
    let run = scan(vec![
        (
            "https://shop.test/",
            Some(vec![
                finding("hsts", Warning, "detail.hstsMissing"),
                finding("csp", Warning, "detail.cspInline"),
                finding("framing", Warning, "detail.framingMissing"),
            ]),
        ),
        (
            "https://shop.test/a",
            Some(vec![
                finding("hsts", Warning, "detail.hstsMissing"),
                finding("framing", Review, "detail.framingMissing"),
            ]),
        ),
        ("https://shop.test/down", None),
    ]);
    let review = accepted.on(date("2026-12-01")).review(&run);
    assert_eq!(
        review,
        super::Review {
            warnings: 4,
            accepted: 2,
            ended: vec![1],
            // A review is not a warning, and a page without a report says nothing.
            unused: vec![2],
        }
    );
    assert_eq!(review.open(), 2);
    // On its last day the accepted warning still applies.
    let earlier = accepted.on(date("2026-11-30")).review(&run);
    assert_eq!((earlier.accepted, earlier.ended.len()), (3, 0));
    assert_eq!(
        AcceptedWarnings::default()
            .on(date("2026-12-01"))
            .review(&run)
            .open(),
        4
    );
}

#[test]
fn a_baseline_gate_counts_only_new_warnings_that_no_accepted_warning_covers() {
    use Status::*;
    let pages = [
        "https://shop.test/".to_owned(),
        "https://shop.test/new".to_owned(),
    ];
    let accepted = AcceptedWarnings::new(
        &[
            input("hsts", "detail.hstsMissing", None),
            AcceptedWarningInput {
                last_day: Some("2026-11-30".into()),
                ..input("csp", "detail.cspInline", Some("https://shop.test/new"))
            },
        ],
        &pages,
    )
    .unwrap();
    let ok = |check| finding(check, Pass, "detail.https");
    let baseline = scan(vec![(
        "https://shop.test/",
        Some(vec![ok("hsts"), ok("csp"), ok("framing")]),
    )]);
    let current = scan(vec![
        (
            "https://shop.test/",
            Some(vec![
                finding("hsts", Warning, "detail.hstsMissing"),
                ok("csp"),
                finding("framing", Warning, "detail.framingMissing"),
            ]),
        ),
        (
            "https://shop.test/new",
            Some(vec![
                finding("hsts", Warning, "detail.hstsMissing"),
                finding("csp", Warning, "detail.cspInline"),
                ok("framing"),
            ]),
        ),
    ]);
    let comparison = compare_scans(&baseline, &current).unwrap();
    assert_eq!(comparison.new_warnings, 4);
    // HSTS is accepted on both pages. Framing has no accepted warning, and the one
    // for CSP has ended.
    let judge = accepted.on(date("2026-12-01"));
    assert_eq!(judge.open_new_warnings(&comparison), 2);
    assert_eq!(
        AcceptedWarnings::default()
            .on(date("2026-12-01"))
            .open_new_warnings(&comparison),
        4
    );
}

#[test]
fn an_accepted_warning_is_written_with_its_settings_in_order() {
    let pages = ["https://shop.test/".to_owned()];
    let accepted = AcceptedWarnings::new(
        &[
            AcceptedWarningInput {
                last_day: Some("2027-03-31".into()),
                ..input("hsts", "detail.hstsMissing", Some("shop.test"))
            },
            input("csp", "detail.cspInline", None),
        ],
        &pages,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_string(&accepted).unwrap(),
        r#"[{"check":"hsts","detail":"detail.hstsMissing","address":"https://shop.test/","reason":"Known and planned.","lastDay":"2027-03-31"},{"check":"csp","detail":"detail.cspInline","reason":"Known and planned."}]"#
    );
}
