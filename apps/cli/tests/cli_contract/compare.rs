//! Two reports compared, and a scan held against a baseline.

use crate::support::{
    SCAN_PAGE, asks_for_action, audited_output, cli, cli_without_paths, complete_with_open_stdin,
    refused_address, report_of, scan_bytes, serve_in_order, serve_recording,
};

#[test]
fn compare_saved_reports_by_id_offline_without_promoting_differences_to_warnings() {
    let directory = tempfile::tempdir().unwrap();
    let a = directory.path().join("private-first.json");
    let b = directory.path().join("private-second.json");
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let original = audited_output(&["--json"], None);
    let mut first: serde_json::Value = report_of(&original.stdout);
    first["origin"] = format!("https://{}", trap.local_addr().unwrap()).into();
    first["unknown"] = "private-canary".into();
    let bytes = scan_bytes(&first);
    std::fs::write(&a, &bytes).unwrap();
    let args = [
        "--report",
        a.to_str().unwrap(),
        "--compare",
        b.to_str().unwrap(),
    ];
    let check = |second: &serde_json::Value| {
        let input = scan_bytes(second);
        std::fs::write(&b, &input).unwrap();
        let output = complete_with_open_stdin(&args, b"");
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("private-"));
        assert_eq!(std::fs::read(&b).unwrap(), input);
        text
    };
    let mut second = first.clone();
    second["findings"].as_array_mut().unwrap().reverse();
    second["elapsedMs"] = 999.into();
    second["headerCount"] = 22.into();
    let same = check(&second);
    assert!(same.contains("Every check has the same recorded status"));
    assert!(!same.contains("response contexts differ"));
    second["httpStatus"] = 403.into();
    second["authentication"] = "bearer".into();
    let changed_context = check(&second);
    assert!(changed_context.contains("response contexts differ"));
    // Facts sit in two columns: the label, the first report, then the second.
    let row = |text: &str, label: &str| {
        text.lines()
            .find(|line| line.trim_start().starts_with(label))
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap()
    };
    assert!(row(&changed_context, "HTTP status").ends_with(" 403"));
    assert!(row(&changed_context, "Access").ends_with("No token Bearer token"));
    assert!(changed_context.contains("Every check has the same recorded status"));
    for finding in second["findings"].as_array_mut().unwrap() {
        match finding["id"].as_str().unwrap() {
            "hsts" => finding["detailKey"] = "detail.hstsMissing".into(),
            "csp" => finding["guidanceKey"] = "guidance.cspInspect".into(),
            "https" => finding["status"] = "review".into(),
            _ => {}
        }
    }
    let changed = check(&second);
    assert!(changed.contains("Checks with differences: 3 of 21"));
    assert!(!changed.contains("New warnings:"));
    // Only a side that asks for action says what to do.
    let asking = |report: &serde_json::Value| {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| ["https", "hsts", "csp"].contains(&f["id"].as_str().unwrap()))
            .filter(|f| asks_for_action(&f["status"]))
            .count()
    };
    let expected = asking(&first) + asking(&second);
    assert!(expected > 0);
    assert_eq!(changed.matches("What to do:").count(), expected);
    let titles: Vec<_> = ["check.https", "check.hsts", "check.csp"]
        .map(|key| {
            changed
                .lines()
                .position(|line| line.starts_with(header_audit::text::english(key)))
                .unwrap()
        })
        .into();
    assert!(titles.is_sorted());
    assert!(changed.contains(header_audit::text::english("detail.hstsMissing")));
    assert!(changed.contains(header_audit::text::english("guidance.cspInspect")));
    assert_eq!(std::fs::read(&a).unwrap(), bytes);
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn compare_rejects_invalid_files_and_incompatible_modes_without_partial_output() {
    let directory = tempfile::tempdir().unwrap();
    let a = directory.path().join("private-first.json");
    let b = directory.path().join("private-second.json");
    let valid = audited_output(&["--json"], None).stdout;
    std::fs::write(&a, &valid).unwrap();
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    for contents in [b"private-invalid".to_vec(), vec![b' '; 131_073]] {
        std::fs::write(b, &contents).unwrap();
        for (first, second) in [(a, b), (b, a)] {
            let output = complete_with_open_stdin(&["--report", first, "--compare", second], b"");
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert!(
                !String::from_utf8(output.stderr)
                    .unwrap()
                    .contains("private-")
            );
        }
        assert_eq!(std::fs::read(b).unwrap(), contents);
    }
    for args in [
        vec!["--compare", a],
        vec!["--report", a, "--compare"],
        vec!["--compare", a, "--compare", a, "--report", a],
        vec!["--report", a, "--compare", a, "--status", "review"],
        vec!["--report", a, "--compare", a, "--json"],
        vec!["--report", a, "--compare", a, "--bearer-stdin"],
        vec!["https://example.test", "--compare", a],
    ] {
        let output = complete_with_open_stdin(&args, b"");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains("usage"));
    }
    assert_eq!(std::fs::read(a).unwrap(), valid);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
}

/// The page of [`SCAN_PAGE`] with a cookie browsers reject, which is one more warning.
const REJECTED_COOKIE_PAGE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: __Host-sid=private-canary; Secure; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn new_warnings(count: usize) -> String {
    header_audit::text::english("compare.newWarnings").replace("{count}", &count.to_string())
}

#[test]
fn baseline_gate_fails_only_for_warnings_the_baseline_did_not_have() {
    use header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let baseline = directory.path().join("private-baseline.json");
    let current = directory.path().join("private-current.json");
    let (baseline, current) = (baseline.to_str().unwrap(), current.to_str().unwrap());
    let (address, worker) = serve_in_order(&[SCAN_PAGE, SCAN_PAGE, REJECTED_COOKIE_PAGE]);
    let (code, stdout, _) = cli_without_paths(&[&address, "--json", "--output", baseline]);
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
    let saved: serde_json::Value = report_of(&std::fs::read(baseline).unwrap());
    let warnings = saved["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["status"] == "warning")
        .count();
    assert!(warnings > 0);
    let repeated = english("compare.repeatedWarnings").replace("{count}", &warnings.to_string());

    // Known warnings alone keep exit code 0, and the output says they are still there.
    let (code, stdout, stderr) = cli_without_paths(&[&address, "--baseline", baseline]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for expected in [
        english("compare.baselineTitle"),
        english("compare.baselineNotice"),
        english("compare.thisAudit"),
        english("compare.noChanges"),
        &new_warnings(0),
        &repeated,
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }
    assert!(!stdout.contains(english("import.notice")));
    assert!(!stdout.contains(english("compare.differentContext")));

    // The comparison owns stdout, so a report format must go to a file.
    let gate = [address.as_str(), "--baseline", baseline];
    let (code, stdout, stderr) =
        cli_without_paths(&[&gate[..], &["--markdown", "--output", "-"]].concat());
    assert_eq!((code, stdout.as_str()), (Some(2), ""));
    assert!(stderr.contains(english("error.baselineOutput")));

    let (code, stdout, stderr) =
        cli_without_paths(&[&gate[..], &["--json", "--output", current]].concat());
    worker.join().unwrap();
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stderr.contains(english("export.saved")));
    let tagged = stdout
        .lines()
        .find(|line| line.starts_with(english("check.cookies")))
        .unwrap();
    let tag = format!("|  {}", english("compare.newWarning"));
    assert!(tagged.ends_with(&tag), "{tagged}");
    assert_eq!(stdout.matches(&tag).count(), 1);
    assert!(stdout.contains(&new_warnings(1)) && stdout.contains(&repeated));
    assert!(stdout.contains("Checks with differences: 1 of 21"));
    let saved = std::fs::read_to_string(current).unwrap();
    assert!(!saved.contains("private-canary"));
}

#[test]
fn baseline_gate_holds_for_saved_reports_in_both_directions() {
    use header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let baseline = directory.path().join("private-baseline.json");
    let current = directory.path().join("private-current.json");
    let (baseline, current) = (baseline.to_str().unwrap(), current.to_str().unwrap());
    let (address, worker) = serve_in_order(&[SCAN_PAGE, REJECTED_COOKIE_PAGE]);
    for path in [baseline, current] {
        let (code, stdout, _) = cli_without_paths(&[&address, "--json", "--output", path]);
        assert_eq!((code, stdout.as_str()), (Some(1), ""));
    }
    worker.join().unwrap();
    let saved = std::fs::read(current).unwrap();

    let (code, stdout, _) = cli_without_paths(&["--report", current, "--baseline", baseline]);
    assert_eq!(code, Some(1));
    assert!(stdout.contains(english("compare.currentReport")));
    assert!(stdout.contains(&new_warnings(1)));
    assert!(stdout.contains(english("import.notice")));
    let (code, stdout, _) = cli_without_paths(&["--report", baseline, "--baseline", current]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(&new_warnings(0)));
    let tag = format!("|  {}", english("compare.newWarning"));
    assert!(!stdout.contains(&tag));
    // A plain comparison is no gate.
    let (code, stdout, _) = cli_without_paths(&["--report", current, "--compare", baseline]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(english("compare.title")));
    assert!(!stdout.contains(english("compare.baselineTitle")));
    assert!(!stdout.contains("New warnings:"));
    assert_eq!(std::fs::read(current).unwrap(), saved);
}

#[test]
fn baseline_problems_stop_before_the_token_and_any_request() {
    use header_audit::text::english;
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("https://{}", trap.local_addr().unwrap());
    let url = url.as_str();
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    let (valid, invalid, missing, created) = (
        path("private-valid.json"),
        path("private-invalid.json"),
        path("private-missing.json"),
        path("private-new.json"),
    );
    std::fs::write(&valid, audited_output(&["--json"], None).stdout).unwrap();
    std::fs::write(&invalid, b"private-invalid").unwrap();
    let (valid, invalid, missing, created) = (&*valid, &*invalid, &*missing, &*created);
    let expect_failure = |args: &[&str], message: &str| {
        let output = complete_with_open_stdin(args, b"");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains("private-"), "{stderr}");
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    };
    for (baseline, message) in [
        (invalid, english("error.importInvalid")),
        (missing, english("error.importRead")),
    ] {
        for extra in [
            &[][..],
            &["--bearer-stdin"],
            &["--json", "--output", created, "--dry-run"],
        ] {
            let mut args = vec![url, "--baseline", baseline];
            args.extend(extra);
            expect_failure(&args, message);
        }
        expect_failure(&["--report", valid, "--baseline", baseline], message);
    }
    for args in [
        &[url, "--baseline"][..],
        &["--baseline", valid],
        &[url, "--baseline", valid, "--baseline", valid],
        &[url, "--baseline", valid, "--status", "warning"],
        &[url, "--baseline", "--json"],
        &["--report", valid, "--baseline", valid, "--compare", valid],
        &[
            "--report",
            valid,
            "--baseline",
            valid,
            "--json",
            "--output",
            created,
        ],
    ] {
        expect_failure(args, "usage");
    }
    for args in [
        &[url, "--baseline", valid, "--json"][..],
        &[url, "--baseline", valid, "--html", "--output", "-"],
    ] {
        expect_failure(args, english("error.baselineOutput"));
    }
    let preview = complete_with_open_stdin(
        &[
            url,
            "--baseline",
            valid,
            "--json",
            "--output",
            created,
            "--dry-run",
        ],
        b"",
    );
    assert_eq!(preview.status.code(), Some(0));
    let text = String::from_utf8(preview.stdout).unwrap();
    assert!(text.contains("Baseline argument (escaped): "), "{text}");
    assert!(text.contains("exit code 1 will mean at least one new warning"));
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
}

#[test]
fn a_baseline_of_several_addresses_matches_each_address() {
    let t = header_audit::text::english;
    static PAGES: [&str; 5] = [SCAN_PAGE; 5];
    let (server, worker) = serve_recording(&PAGES);
    let directory = tempfile::tempdir().unwrap();
    let baseline = directory.path().join("baseline.json");
    let current = directory.path().join("current.json");
    let (a, b, c) = (
        format!("{server}/a"),
        format!("{server}/b"),
        format!("{server}/c"),
    );
    // Plain HTTP warns, so the baseline itself exits with 1.
    let (code, _, _) = cli(&[&a, &b, "--json", "--output", baseline.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    // A new address brings warnings the baseline never had for it.
    let (code, stdout, _) = cli(&[&a, &b, &c, "--baseline", baseline.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains(&format!(
        "{}: {}",
        t("compare.baseline"),
        t("compare.notListed")
    )));
    assert!(stdout.contains(&c));
    assert!(!stdout.contains(&t("compare.newWarnings").replace("{count}", "0")));
    // An address without a report makes the gate incomplete, whatever the warnings.
    let down = refused_address();
    let (code, _, _) = cli(&[
        &a,
        &down,
        "--json",
        "--output",
        current.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(3));
    let (code, stdout, _) = cli(&[
        "--report",
        current.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(3));
    assert!(stdout.contains(&format!(
        "{}: {}",
        t("compare.baseline"),
        t("compare.notListed")
    )));
    assert!(stdout.contains(t("error.connection")));
    // Viewing the incomplete file alone gives the same exit code, and comparing two files 0.
    let (code, stdout, _) = cli(&["--report", current.to_str().unwrap()]);
    assert_eq!(code, Some(3));
    assert!(stdout.contains(t("import.notice")) && stdout.contains(t("scan.incompleteTitle")));
    let (code, _, _) = cli(&[
        "--report",
        current.to_str().unwrap(),
        "--compare",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(worker.join().unwrap().len(), 5);
}
