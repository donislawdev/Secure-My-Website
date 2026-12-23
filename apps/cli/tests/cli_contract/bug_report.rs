//! One problem written as a bug report instead of the result.

use crate::support::{SCAN_PAGE, audited_response, cli, report_of, scan_bytes};
use header_audit::text::english;

#[test]
fn a_scan_writes_one_problem_and_keeps_its_exit_code() {
    let plain = audited_response(&[], None, SCAN_PAGE);
    let written = audited_response(&["--bug-report", "framing"], None, SCAN_PAGE);
    assert_eq!(written.status.code(), plain.status.code());
    assert_eq!(written.status.code(), Some(1));
    let text = String::from_utf8(written.stdout).unwrap();
    assert!(text.starts_with("## Frame protection\n"), "{text}");
    assert!(text.contains(english("detail.framingMissing")), "{text}");
    assert!(text.contains("curl -sSI -X GET \"http://127.0.0.1:"));
    assert!(text.contains("Found with Secure My Website"));
    // Only this problem, and no other check.
    assert_eq!(text.matches("\n## ").count(), 0);
    assert!(!text.contains(english("detail.cspMissing")));
}

#[test]
fn a_check_without_a_problem_says_so_and_writes_no_report() {
    // The page is asked over http://, where this check has nothing to judge.
    let none = audited_response(&["--bug-report", "hsts"], None, SCAN_PAGE);
    assert_eq!(none.status.code(), Some(1), "other checks found problems");
    assert!(none.stdout.is_empty());
    let said = String::from_utf8(none.stderr).unwrap();
    assert!(said.contains("No bug report"), "{said}");
    assert!(said.contains(english("check.hsts")), "{said}");
}

#[test]
fn a_saved_report_gives_the_same_problem_without_a_request() {
    let saved = audited_response(&["--json"], None, SCAN_PAGE);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.json");
    std::fs::write(&path, scan_bytes(&report_of(&saved.stdout))).unwrap();
    let path = path.to_str().unwrap();
    let (code, text, said) = cli(&["--report", path, "--bug-report", "framing"]);
    assert_eq!((code, said.as_str()), (Some(1), ""));
    assert!(text.starts_with("## Frame protection\n"), "{text}");
    assert!(text.contains("from a saved report"), "{text}");
}

#[test]
fn a_bug_report_is_the_only_thing_written_and_needs_a_known_check() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("http://{}/", trap.local_addr().unwrap());
    for (more, reason) in [
        (vec!["--bug-report"], "error.checkName"),
        (vec!["--bug-report", "private-canary"], "error.checkName"),
        // A name is written as in the JSON report.
        (vec!["--bug-report", "CSP"], "error.checkName"),
        (vec!["--bug-report", ""], "error.checkName"),
        (
            vec!["--bug-report", "csp", "--bug-report", "hsts"],
            "error.arguments",
        ),
        (vec!["--bug-report", "csp", "--json"], "error.arguments"),
        (
            vec!["--bug-report", "csp", "--markdown", "--output", "new.md"],
            "error.arguments",
        ),
        (
            vec!["--bug-report", "csp", "--status", "warning"],
            "error.arguments",
        ),
        (
            vec!["--bug-report", "csp", "--baseline", "missing.json"],
            "error.arguments",
        ),
        (
            vec!["--bug-report", "csp", "--save-project", "new.json"],
            "error.arguments",
        ),
    ] {
        let (code, stdout, stderr) = cli(&[&[url.as_str()][..], &more].concat());
        assert_eq!((code, stdout.as_str()), (Some(2), ""), "{more:?}");
        assert!(stderr.contains(english(reason)), "{more:?}: {stderr}");
        assert!(!stderr.contains("private-canary"));
    }
    let (code, stdout, stderr) = cli(&[
        "--report",
        "missing.json",
        "--compare",
        "missing.json",
        "--bug-report",
        "csp",
    ]);
    assert_eq!((code, stdout.as_str()), (Some(2), ""));
    assert!(stderr.contains(english("error.arguments")), "{stderr}");
    let (code, stdout, _) = cli(&[&url, "--dry-run", "--bug-report", "csp"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(english("cli.dryRunBugReport")), "{stdout}");
    let asked = trap.accept().unwrap_err().kind();
    assert_eq!(asked, std::io::ErrorKind::WouldBlock);
}

/// The help is where somebody finds the names.
#[test]
fn the_help_lists_every_check_by_name() {
    let help = english("cli.help");
    let start = help.find("CHECK is one of: ").unwrap();
    let names = help[start..].lines().next().unwrap();
    let names = names.trim_start_matches("CHECK is one of: ");
    assert_eq!(names, format!("{}.", header_audit::check_ids().join(", ")));
}
