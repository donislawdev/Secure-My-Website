use super::*;
use crate::{Status, import::parse_scan};

/// A scan of two addresses, one of them without a result, with something in every setting.
fn scan() -> ScanRun {
    parse_scan(include_bytes!("../../../fuzz/seeds/saved_report/example")).unwrap()
}

fn report(scan: &mut ScanRun, index: usize) -> &mut Report {
    match &mut scan.entries[index].outcome {
        crate::scan::ScanOutcome::Report(report) => report,
        crate::scan::ScanOutcome::Failure(_) => panic!("no report"),
    }
}

/// Gives the check at the first address another result.
fn set(scan: &mut ScanRun, check: &str, status: Status, detail_key: &'static str) {
    let findings = &mut report(scan, 0).findings;
    let finding = findings.iter_mut().find(|item| item.id == check).unwrap();
    finding.status = status;
    finding.detail_key = detail_key;
}

/// The same scan with the first address repeated under other names.
fn at(addresses: &[&str]) -> ScanRun {
    let mut scan = scan();
    let first = scan.entries.swap_remove(0);
    scan.entries = addresses
        .iter()
        .map(|address| ScanEntry {
            address: (*address).to_owned(),
            ..first.clone()
        })
        .collect();
    scan
}

fn written_for(scan: &ScanRun, check: &str) -> String {
    for_check(scan, check, false, Language::En).unwrap_or_else(|| panic!("no report for {check}"))
}

/// The lines to copy, in the order they stand in the report.
fn commands(report: &str) -> Vec<&str> {
    let blocks = report.split("\n```\n").skip(1).step_by(2);
    blocks.flat_map(str::lines).collect()
}

#[test]
fn a_report_says_where_what_why_and_how_to_see_and_check_it() {
    let scan = scan();
    let written = written_for(&scan, "framing");
    let parts = [
        "## Frame protection",
        "To fix**",
        "### Where",
        "- `https://shop.example/`",
        "Addresses without a result in this scan: 1 of 2",
        "### What it means",
        "### What to do",
        "### How to see it yourself",
        "curl -sSI -X GET \"https://shop.example/\"",
        "On Windows, use PowerShell",
        "### How to check the fix",
        "secure-my-website \"https://shop.example/\"",
        "Found with Secure My Website",
        SOURCE_PAGE,
    ];
    let mut from = 0;
    for part in parts {
        let place = written[from..].find(part);
        from += place.unwrap_or_else(|| panic!("{part} is missing or out of order:\n{written}"));
    }
    assert!(!written.contains("from a saved report"));
    let saved = for_check(&scan, "framing", true, Language::En).unwrap();
    assert!(saved.contains("from a saved report, so the site may have changed since"));
    let polish = for_check(&scan, "framing", false, Language::Pl).unwrap();
    assert!(polish.contains("### Jak sprawdzić poprawkę"), "{polish}");
}

#[test]
fn only_a_problem_of_the_site_gets_a_report() {
    let mut scan = scan();
    let detail = "detail.framingMissing";
    for (status, wanted) in [
        (Status::Warning, true),
        (Status::Review, true),
        (Status::Pass, false),
        (Status::Info, false),
        (Status::NotApplicable, false),
    ] {
        set(&mut scan, "framing", status, detail);
        let written = for_check(&scan, "framing", false, Language::En);
        assert_eq!(written.is_some(), wanted, "{status:?}");
    }
    // The check could not judge the page, so there is nothing to fix on it.
    for unjudged in ["detail.redirectStopped", "detail.framingCspUncertain"] {
        set(&mut scan, "framing", Status::Review, unjudged);
        assert_eq!(for_check(&scan, "framing", false, Language::En), None);
        assert_eq!(for_address(&scan, 0, "framing", false, Language::En), None);
    }
    assert_eq!(for_check(&scan, "planted", false, Language::En), None);
    // The second address has no result, and there is no third one.
    for index in [1, 2, usize::MAX] {
        assert_eq!(for_address(&scan, index, "csp", false, Language::En), None);
    }
}

#[test]
fn the_same_problem_is_one_report_and_another_one_stands_apart() {
    let addresses = [
        "https://a.example/",
        "https://b.example/",
        "https://c.example/x",
    ];
    let mut scan = at(&addresses);
    let written = written_for(&scan, "framing");
    assert_eq!(written.matches("## Frame protection\n").count(), 1);
    assert!(written.contains(
        "secure-my-website \"https://a.example/\" \"https://b.example/\" \"https://c.example/x\""
    ));
    // In the window, the address on screen comes first and its evidence is shown.
    let here = for_address(&scan, 2, "framing", false, Language::En).unwrap();
    assert!(here.contains(
        "### Where\n\n- `https://c.example/x`\n- `https://a.example/`\n- `https://b.example/`\n"
    ));
    assert!(here.contains("curl -sSI -X GET \"https://c.example/x\""));

    set(&mut scan, "framing", Status::Review, "detail.framingCspAny");
    let written = written_for(&scan, "framing");
    let (first, second) = written.split_once("\n---\n\n").unwrap();
    assert!(
        first.contains("To fix**"),
        "the more serious one comes first"
    );
    assert!(first.contains("https://b.example/") && !first.contains("https://a.example/"));
    assert!(second.contains("https://a.example/") && !second.contains("https://b.example/"));
}

/// How each kind of problem can be seen, on what the example report holds.
#[test]
fn the_commands_ask_what_the_check_asked() {
    let page = "\"https://shop.example/\"";
    let cases = [
        ("csp", "detail.cspInline", vec![format!("curl -sSi {page}")]),
        (
            "cookies",
            "detail.cookiesUnencrypted",
            vec![format!("curl -sSI -X GET {page}")],
        ),
        (
            "cors",
            "detail.corsWildcard",
            vec![format!(
                "curl -sSI -X GET -H \"Origin: https://secure-my-website.invalid\" {page}"
            )],
        ),
        (
            "cors",
            "detail.corsProbePrefixCredentials",
            vec![format!(
                "curl -sSI -X GET -H \"Origin: https://shop.example.secure-my-website.invalid\" {page}"
            )],
        ),
        (
            "cors",
            "detail.corsNullCredentials",
            vec![format!("curl -sSI -X GET -H \"Origin: null\" {page}")],
        ),
        (
            "cors",
            "detail.corsPreflight",
            vec![format!(
                "curl -sSI -X OPTIONS -H \"Origin: https://secure-my-website.invalid\" \
                 -H \"Access-Control-Request-Method: POST\" \
                 -H \"Access-Control-Request-Headers: content-type\" {page}"
            )],
        ),
        (
            "redirect",
            "detail.redirectLate",
            vec!["curl -sSLI -X GET \"http://shop.example/\"".to_owned()],
        ),
        (
            "dnssec",
            "detail.dnssecBroken",
            vec!["dig +short DS shop.dev".to_owned()],
        ),
        (
            "ipv6",
            "detail.ipv6NoConnection",
            vec![
                "dig +short AAAA shop.dev".to_owned(),
                format!("curl -sS6I -X GET {page}"),
            ],
        ),
        (
            "ipv6",
            "detail.ipv6NotPublic",
            vec!["dig +short AAAA shop.dev".to_owned()],
        ),
        (
            "mtasts",
            "detail.mtaStsNoFile",
            vec![
                "dig +short TXT _mta-sts.shop.dev".to_owned(),
                "curl -sSi \"https://mta-sts.shop.dev/.well-known/mta-sts.txt\"".to_owned(),
            ],
        ),
        ("mixed", "detail.mixedActive", vec![]),
        ("integrity", "detail.integrityMissing", vec![]),
        ("https", "detail.certificateEndsSoon", vec![]),
    ];
    for (check, detail, mut expected) in cases {
        let mut scan = scan();
        set(&mut scan, check, Status::Warning, detail);
        let written = written_for(&scan, check);
        expected.push(format!("secure-my-website {page}"));
        assert_eq!(commands(&written), expected, "{check} {detail}");
        let explained = written.contains("### How to see it yourself");
        assert_eq!(explained, check != "https", "{check}");
        let windows = expected.iter().any(|line| line.starts_with("curl "));
        assert_eq!(written.contains("write curl.exe"), windows, "{check}");
    }
}

#[test]
fn a_check_that_is_asked_for_says_how_to_ask_again() {
    for (check, detail, option) in [
        ("preloadlist", "detail.preloadListAtRisk", "--preload-list"),
        (
            "exposedfiles",
            "detail.exposedFilesSecrets",
            "--exposed-files",
        ),
        (
            "exposedfiles",
            "detail.exposedFilesOwn",
            "--exposed-files-from paths.txt",
        ),
    ] {
        let mut scan = scan();
        set(&mut scan, check, Status::Warning, detail);
        let written = written_for(&scan, check);
        let last = commands(&written).pop().unwrap();
        assert_eq!(
            last,
            format!("secure-my-website \"https://shop.example/\" {option}")
        );
    }
}

#[test]
fn a_command_goes_where_the_audit_went_and_never_holds_the_token() {
    let mut scan = scan();
    report(&mut scan, 0).authentication = RequestAuthentication::Bearer;
    report(&mut scan, 0).redirects_followed = 2;
    let written = written_for(&scan, "framing");
    assert!(written.contains(
        "curl -sSLI -X GET \"https://shop.example/\" -H \"Authorization: Bearer YOUR_TOKEN\"\n"
    ));
    assert!(written.contains("the headers that count are the last ones"));
    assert!(written.contains("secure-my-website \"https://shop.example/\" --bearer-stdin\n"));
    // The audit stopped at a redirect that leaves the site, so curl must not go on.
    report(&mut scan, 0).redirect_stopped = true;
    assert!(written_for(&scan, "framing").contains("curl -sSI -X GET "));
}

#[test]
fn an_address_stays_one_argument_of_a_command() {
    for (address, expected) in [
        (
            "https://a.example/b?c=d&e=f#g",
            "https://a.example/b?c=d&e=f#g",
        ),
        (
            "https://[2001:db8::1]:8443/x",
            "https://[2001:db8::1]:8443/x",
        ),
        (
            "https://a.example/$(id)`id`",
            "https://a.example/%24(id)%60id%60",
        ),
        ("https://a.example/\";id;\"", "https://a.example/%22;id;%22"),
        ("https://a.example/!!\\", "https://a.example/%21%21%5C"),
        (
            "https://a.example/{a,b}[1-9]",
            "https://a.example/%7Ba,b%7D%5B1-9%5D",
        ),
        // A host that ends without a slash.
        ("https://a.example?a=[1-9]", "https://a.example?a=%5B1-9%5D"),
        (
            "https://a.example#[1-9]//[2]",
            "https://a.example#%5B1-9%5D//%5B2%5D",
        ),
        (
            "https://a.example/%USERNAME%",
            "https://a.example/%25USERNAME%25",
        ),
        ("https://a.example/%C5%82%", "https://a.example/%C5%82%25"),
        ("https://a.example/a b\nc", "https://a.example/a%20b%0Ac"),
        // PowerShell ends quotes at the typographic ones as well.
        ("https://a.example/\u{201d}", "https://a.example/%E2%80%9D"),
    ] {
        assert_eq!(quoted(address), format!("\"{expected}\""));
    }
    for name in ["shop.example", "_dmarc.shop.example", "xn--l-0ga.pl"] {
        assert_eq!(dns_name(name), Some(name));
    }
    for name in ["", "-x", "a b", "a;id", "a\nb", "$(id)", "\u{142}.pl"] {
        assert_eq!(dns_name(name), None, "{name}");
    }
}

#[test]
fn long_evidence_is_shortened_and_says_so() {
    let row = |size: usize| ("Label".to_owned(), "x".repeat(size));
    let whole = vec![row(10), row(MAX_EVIDENCE_BYTES - 10)];
    assert_eq!(shortened(whole.clone()), (whole, 0));
    let (kept, left_out) = shortened(vec![row(10), row(MAX_EVIDENCE_BYTES), row(1)]);
    assert_eq!((kept, left_out), (vec![row(10)], 2));
    // The first line always stays, so there is something to look at.
    let (kept, left_out) = shortened(vec![row(MAX_EVIDENCE_BYTES + 1), row(1)]);
    assert_eq!((kept.len(), left_out), (1, 1));
    let lines = ("Hosts".to_owned(), "a.example\n".repeat(2_000));
    let (kept, left_out) = shortened(vec![lines]);
    assert_eq!(kept[0].1.lines().count() + left_out, 2_000);
    assert!(kept[0].1.len() <= MAX_EVIDENCE_BYTES + 2_000 && left_out > 0);

    let mut scan = scan();
    let cookies = report(&mut scan, 0).settings.cookies.as_mut().unwrap();
    cookies.records = vec![cookies.records[0].clone(); 2_000];
    let written = written_for(&scan, "cookies");
    assert!(written.contains("Lines left out here: "), "{written}");
    assert!(written.len() < 3 * MAX_EVIDENCE_BYTES, "{}", written.len());
}
