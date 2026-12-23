use super::*;
use crate::{
    auth::BearerToken,
    export::{ReportFormat, render_scan},
    import::parse_scan,
    text::Language,
};
use std::{cell::Cell, net::TcpListener};

fn plan(inputs: &[&str]) -> Result<ScanPlan, PlanError> {
    ScanPlan::new(inputs, false)
}

fn error(key: &'static str, index: usize) -> PlanError {
    PlanError {
        key,
        index: Some(index),
        first: None,
    }
}

#[test]
fn a_plan_names_each_address_without_query_or_fragment() {
    let plan = plan(&[
        "shop.test",
        "HTTPS://Shop.Test:443/Login?next=/account#form",
        "http://shop.test:80/api/v1/",
        "https://shop.test/search?q=a",
    ])
    .unwrap();
    assert_eq!(
        plan.addresses(),
        [
            "https://shop.test/",
            "https://shop.test/Login",
            "http://shop.test/api/v1/",
            "https://shop.test/search",
        ]
    );
    assert_eq!(plan.authentication(), RequestAuthentication::None);
}

#[test]
fn a_list_is_rejected_whole_before_any_request() {
    let none: [&str; 0] = [];
    assert_eq!(
        ScanPlan::new(&none, false).unwrap_err(),
        PlanError::list("error.addressListEmpty")
    );
    let many: Vec<String> = (0..=MAX_SCAN_ADDRESSES)
        .map(|n| format!("https://shop.test/{n}"))
        .collect();
    assert!(ScanPlan::new(&many[..MAX_SCAN_ADDRESSES], false).is_ok());
    assert_eq!(
        ScanPlan::new(&many, false).unwrap_err(),
        PlanError::list("error.addressListLimit")
    );
    // The message states the same limit as the code.
    assert!(
        crate::text::english("error.addressListLimit").contains(&format!(" {MAX_SCAN_ADDRESSES} "))
    );
    assert_eq!(
        plan(&["shop.test", "ftp://shop.test", "a b"]).unwrap_err(),
        error("error.invalidUrl", 1)
    );
    assert_eq!(
        plan(&["https://user:pw@shop.test"]).unwrap_err(),
        error("error.invalidUrl", 0)
    );
}

#[test]
fn addresses_that_would_be_saved_the_same_are_repeats() {
    for (first, second) in [
        ("https://shop.test/a", "https://shop.test/a"),
        ("https://shop.test/a?x=1", "https://shop.test/a?x=2"),
        ("https://shop.test/a", "https://shop.test/a#top"),
        ("shop.test", "HTTPS://SHOP.TEST:443/"),
    ] {
        assert_eq!(
            plan(&["https://other.test", first, second]).unwrap_err(),
            PlanError {
                key: "error.addressRepeated",
                index: Some(2),
                first: Some(1),
            },
            "{first} {second}"
        );
    }
    // Different paths, schemes and ports are different addresses.
    assert!(
        plan(&[
            "https://shop.test/a",
            "https://shop.test/A",
            "http://shop.test/a",
            "https://shop.test:8443/a",
        ])
        .is_ok()
    );
}

#[test]
fn a_token_goes_only_to_https_addresses_of_one_origin() {
    let bearer = |inputs: &[&str]| ScanPlan::new(inputs, true);
    let plan = bearer(&["https://api.test/a", "https://api.test/b?page=2"]).unwrap();
    assert_eq!(plan.authentication(), RequestAuthentication::Bearer);
    assert_eq!(
        bearer(&["https://api.test/a", "http://api.test/b"]).unwrap_err(),
        error("error.bearerHttps", 1)
    );
    for other in [
        "https://www.api.test/b",
        "https://api.test:8443/b",
        "https://api.test.evil/b",
    ] {
        assert_eq!(
            bearer(&["https://api.test/a", other]).unwrap_err(),
            error("error.bearerOneOrigin", 1),
            "{other}"
        );
    }
    // Without a token the same list is fine.
    assert!(plan_ok(&["https://api.test/a", "https://www.api.test/b"]));
}

fn plan_ok(inputs: &[&str]) -> bool {
    plan(inputs).is_ok()
}

#[test]
fn a_list_file_keeps_line_numbers_and_skips_comments_and_blank_lines() {
    let text = "\u{feff}# staging pages\r\n\r\n  https://shop.test/  \n\t#https://skipped.test\nshop.test/login\r\n   \n";
    assert_eq!(
        parse_address_list(text.as_bytes()).unwrap(),
        [
            ListedAddress {
                line: 3,
                address: "https://shop.test/".into(),
            },
            ListedAddress {
                line: 5,
                address: "shop.test/login".into(),
            },
        ]
    );
    assert_eq!(parse_address_list(b"# only comments\n\n").unwrap(), []);
    assert_eq!(
        parse_address_list(b"https://shop.test/\xff\n"),
        Err("error.addressListText")
    );
    let full = vec![b'#'; MAX_ADDRESS_LIST_BYTES];
    assert_eq!(parse_address_list(&full).unwrap(), []);
    let over = vec![b'#'; MAX_ADDRESS_LIST_BYTES + 1];
    assert_eq!(parse_address_list(&over), Err("error.addressListSize"));
}

#[test]
fn a_list_file_must_be_a_readable_file_within_the_limit() {
    let directory = tempfile::tempdir().unwrap();
    assert_eq!(
        read_address_list(&directory.path().join("missing.txt")),
        Err("error.addressListRead")
    );
    assert_eq!(
        read_address_list(directory.path()),
        Err("error.addressListRead")
    );
    let large = directory.path().join("large.txt");
    std::fs::write(&large, vec![b'#'; MAX_ADDRESS_LIST_BYTES + 1]).unwrap();
    assert_eq!(read_address_list(&large), Err("error.addressListSize"));
    let list = directory.path().join("list.txt");
    std::fs::write(&list, "https://shop.test/\n").unwrap();
    assert_eq!(read_address_list(&list).unwrap().len(), 1);
}

#[test]
fn a_stopped_scan_records_every_address_it_did_not_request() {
    let plan = plan(&["https://shop.test/a", "https://shop.test/b"]).unwrap();
    let mut called = Vec::new();
    let scan = run(
        &plan,
        None,
        ScanOptions::default(),
        &AtomicBool::new(true),
        |i| called.push(i),
    );
    assert!(called.is_empty());
    assert_eq!(scan.failures(), 2);
    for (entry, address) in scan.entries.iter().zip(plan.addresses()) {
        assert_eq!(entry.address, *address);
        assert_eq!(entry.failure().unwrap().key, "error.scanStopped");
    }
}

#[test]
fn a_token_the_plan_did_not_check_is_never_sent() {
    let token = BearerToken::new("test-only".into()).unwrap();
    for (bearer, token) in [(false, Some(&token)), (true, None)] {
        let plan = ScanPlan::new(&["https://api.test/a"], bearer).unwrap();
        let scan = run(
            &plan,
            token,
            ScanOptions::default(),
            &AtomicBool::new(false),
            |_| panic!("no address may be requested"),
        );
        assert_eq!(scan.entries[0].failure().unwrap().key, "error.tokenInput");
    }
}

type AskList = fn(&str, &[String], &mut dyn FnMut()) -> crate::exposed_files::List;
type AskPaths = fn(
    crate::exposed_files::PageProbe,
    &str,
    &[String],
    &mut dyn FnMut(),
) -> Vec<crate::exposed_files::PathAnswer>;

/// A scan that does not ask for exposed files.
const NO_FILES: Option<crate::exposed_files::Lists<AskList, AskPaths>> = None;

/// An HTTPS address on a local port that refuses connections.
fn refused_origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("https://127.0.0.1:{port}")
}

#[test]
fn a_failed_address_does_not_stop_the_scan_and_one_origin_is_probed_once() {
    let origin = refused_origin();
    let other = refused_origin();
    let plan = plan(&[
        &format!("{origin}/a"),
        &format!("{origin}/b?x=1"),
        &format!("{other}/"),
    ])
    .unwrap();
    let checks = Cell::new(0);
    let mut seen = Vec::new();
    let scan = run_with(
        &plan,
        None,
        Some(|probed: &str| {
            checks.set(checks.get() + 1);
            assert!(probed == origin || probed == other, "{probed}");
            Http3Probe::Unconfirmed
        }),
        None::<fn(&reqwest::Url) -> crate::preload_list::PreloadList>,
        NO_FILES,
        &AtomicBool::new(false),
        |progress: Progress| {
            assert_eq!(progress.total, 3);
            seen.push((progress.position, progress.step));
        },
    );
    // Each address starts with its page, and the refused connection asks HTTP/3,
    // told even when the origin was probed before.
    assert_eq!(
        seen,
        [
            (1, Step::Page),
            (1, Step::Http3),
            (2, Step::Page),
            (2, Step::Http3),
            (3, Step::Page),
            (3, Step::Http3),
        ]
    );
    assert_eq!(checks.get(), 2);
    assert_eq!(scan.failures(), 3);
    for entry in &scan.entries {
        let failure = entry.failure().unwrap();
        assert_eq!(failure.key, "error.connection");
        assert_eq!(failure.initial_origin_probe, Some(Http3Probe::Unconfirmed));
    }
    assert_eq!(scan.entries[1].address, format!("{origin}/b"));
}

#[test]
fn an_address_that_breaks_the_program_does_not_take_the_others_with_it() {
    let (broken, other) = (refused_origin(), refused_origin());
    let plan = plan(&[&format!("{broken}/"), &format!("{other}/")]).unwrap();
    let scan = run_with(
        &plan,
        None,
        Some(|probed: &str| {
            assert!(probed != broken, "a planted mistake");
            Http3Probe::Unconfirmed
        }),
        None::<fn(&reqwest::Url) -> crate::preload_list::PreloadList>,
        NO_FILES,
        &AtomicBool::new(false),
        |_| {},
    );
    let keys: Vec<_> = scan
        .entries
        .iter()
        .map(|entry| entry.failure().unwrap().key)
        .collect();
    assert_eq!(keys, ["error.addressBroke", "error.connection"]);
    // The reason is a text the program has, so the scan saves and opens again.
    let saved = render_scan(&scan, ReportFormat::Json, Language::En).unwrap();
    assert_eq!(parse_scan(&saved).unwrap().failures(), 2);
}

fn report(origin: &str, statuses: &[Status]) -> Report {
    Report {
        settings: Default::default(),
        http_version: None,
        http3_probe: Http3Probe::NotTested,
        authentication: RequestAuthentication::None,
        origin: origin.into(),
        http_status: 200,
        redirects_followed: 0,
        redirect_stopped: false,
        header_count: 0,
        elapsed_ms: 1,
        findings: statuses
            .iter()
            .map(|status| crate::Finding {
                id: "https",
                status: *status,
                title_key: "check.https",
                detail_key: "detail.httpsOk",
                guidance_key: "guidance.https",
            })
            .collect(),
    }
}

#[test]
fn a_saved_scan_names_each_outcome_by_its_own_key() {
    let mut scan = ScanRun::single(
        "http://shop.test/".into(),
        report(
            "https://shop.test",
            &[Status::Warning, Status::Pass, Status::Warning],
        ),
    );
    scan.entries.push(ScanEntry {
        address: "https://shop.test/a".into(),
        outcome: ScanOutcome::Failure(InspectionFailure::from("error.timeout")),
    });
    assert_eq!((scan.warnings(), scan.failures()), (2, 1));
    assert_eq!(scan.entries[0].final_origin(), Some("https://shop.test"));
    assert_eq!(scan.entries[1].final_origin(), None);
    let json = serde_json::to_value(&scan).unwrap();
    assert_eq!(json["schemaVersion"], 3);
    assert_eq!(json["authentication"], "none");
    assert_eq!(json["entries"][0]["address"], "http://shop.test/");
    assert_eq!(json["entries"][0]["report"]["origin"], "https://shop.test");
    assert!(json["entries"][0]["report"].get("schemaVersion").is_none());
    assert_eq!(
        json["entries"][1],
        serde_json::json!({"address": "https://shop.test/a", "failure": {"key": "error.timeout"}})
    );
    let same = ScanRun::single(
        "https://shop.test/".into(),
        report("https://shop.test", &[]),
    );
    assert_eq!(same.entries[0].final_origin(), None);
}

#[test]
fn the_window_learns_which_address_failed_and_which_one_is_being_checked() {
    let error = plan(&["https://shop.test/a", "https://shop.test/a?x"]).unwrap_err();
    assert_eq!(
        serde_json::to_value(ScanFailure::from(error)).unwrap(),
        serde_json::json!({"key": "error.addressRepeated", "index": 1})
    );
    let failure = InspectionFailure {
        key: "error.timeout",
        initial_origin_probe: Some(Http3Probe::TimedOut),
    };
    assert_eq!(
        serde_json::to_value(ScanFailure::from(&failure)).unwrap(),
        serde_json::json!({"key": "error.timeout", "initialOriginProbe": "timedOut"})
    );
    let planned = plan(&["shop.test", "https://shop.test/b?q=1"]).unwrap();
    // The window reads these shapes as ScanProgress and ScanStep in scan.ts.
    assert_eq!(
        serde_json::to_value(planned.progress(1, Step::Page)).unwrap(),
        serde_json::json!({
            "position": 2,
            "total": 2,
            "address": "https://shop.test/b",
            "step": {"kind": "page"}
        })
    );
    let steps = [
        (Step::Http3, serde_json::json!({"kind": "http3"})),
        (Step::Host, serde_json::json!({"kind": "host"})),
        (Step::Domain, serde_json::json!({"kind": "domain"})),
        (Step::Ipv6, serde_json::json!({"kind": "ipv6"})),
        (Step::Cors, serde_json::json!({"kind": "cors"})),
        (
            Step::ExposedFiles {
                place: "https://shop.test/app/".into(),
                sent: 3,
                total: 71,
            },
            serde_json::json!({
                "kind": "exposedFiles",
                "place": "https://shop.test/app/",
                "sent": 3,
                "total": 71
            }),
        ),
        (
            Step::Listings { sent: 1, total: 5 },
            serde_json::json!({"kind": "listings", "sent": 1, "total": 5}),
        ),
        (
            Step::SourceMaps { sent: 2, total: 3 },
            serde_json::json!({"kind": "sourceMaps", "sent": 2, "total": 3}),
        ),
    ];
    for (step, json) in steps {
        assert_eq!(serde_json::to_value(step).unwrap(), json);
    }
    // Only a scan of one address turns its failure into the result.
    let stopped = run(
        &planned,
        None,
        ScanOptions::default(),
        &AtomicBool::new(true),
        |_| {},
    );
    assert!(stopped.only_failure().is_none());
    let one = plan(&["https://shop.test/"]).unwrap();
    let stopped = run(
        &one,
        None,
        ScanOptions::default(),
        &AtomicBool::new(true),
        |_| {},
    );
    assert_eq!(stopped.only_failure().unwrap().key, "error.scanStopped");
}

#[test]
fn an_address_whose_canonical_form_outgrows_the_limit_is_refused_before_any_request() {
    // Typed within the limit, but the scheme and percent-encoding make the request longer,
    // and a report naming it could not be opened again.
    let typed = format!("example.test/{}", "é".repeat(2_030));
    assert!(typed.len() <= 4096);
    let error = ScanPlan::new(&["https://example.test/", typed.as_str()], false).unwrap_err();
    assert_eq!((error.key, error.index), ("error.invalidUrl", Some(1)));
    let plan = ScanPlan::new(&["Example.TEST/a?b=1#c"], false).unwrap();
    assert_eq!(plan.requests(), ["https://example.test/a?b=1"]);
    assert_eq!(plan.addresses(), ["https://example.test/a"]);
}
