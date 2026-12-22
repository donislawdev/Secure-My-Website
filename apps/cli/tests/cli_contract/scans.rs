//! Several addresses in one scan, and a scan saved as a project.

use crate::support::{
    SCAN_PAGE, cli, complete_with_open_stdin, refused_address, report_of, serve_in_order,
    serve_recording,
};

/// A JSON report summed up as the overview of a scan counts it: the groups of its
/// result, problems first, with the statuses that need nothing counted together.
fn overview_counts(report: &serde_json::Value) -> String {
    let t = header_audit::text::english;
    let findings = report["findings"].as_array().unwrap();
    let groups: [(&str, &[&str], &str); 4] = [
        ("▲ ", &["warning"], "status.warning"),
        ("◆ ", &["review"], "status.review"),
        ("✓ ", &["pass"], "status.pass"),
        ("", &["info", "notApplicable"], "checks.folded"),
    ];
    groups
        .iter()
        .filter_map(|(glyph, statuses, label)| {
            let count = findings
                .iter()
                .filter(|f| statuses.iter().any(|status| f["status"] == *status))
                .count();
            (count > 0).then(|| format!("{glyph}{count} {}", t(label)))
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

#[test]
fn several_addresses_share_one_report_and_a_failed_one_makes_it_incomplete() {
    let t = header_audit::text::english;
    static PAGES: [&str; 8] = [SCAN_PAGE; 8];
    let (server, worker) = serve_recording(&PAGES);
    let down = refused_address();
    let first = format!("{server}/");
    let login = format!("{server}/login?session=private-canary");
    let args = [first.as_str(), down.as_str(), login.as_str()];
    let directory = tempfile::tempdir().unwrap();

    // JSON: every address in list order, the failed one with its reason.
    let (code, stdout, stderr) = cli(&[&args[..], &["--json"]].concat());
    assert_eq!(code, Some(3), "{stderr}");
    assert!(!stdout.contains("private-canary") && !stderr.contains("private-canary"));
    let scan: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let entries = scan["entries"].as_array().unwrap();
    let addresses: Vec<_> = entries
        .iter()
        .map(|e| e["address"].as_str().unwrap())
        .collect();
    assert_eq!(
        addresses,
        [first.clone(), down.clone(), format!("{server}/login")]
    );
    assert!(entries[0]["report"].is_object() && entries[2]["report"].is_object());
    assert_eq!(
        entries[1],
        serde_json::json!({"address": down, "failure": {"key": "error.connection"}})
    );
    // Progress goes to stderr, one line per address, without the query.
    for (position, address) in [(1, &first), (2, &down), (3, &format!("{server}/login"))] {
        let line = t("cli.progress")
            .replace("{position}", &position.to_string())
            .replace("{total}", "3")
            .replace("{address}", address);
        assert!(stderr.contains(&line), "{stderr}");
    }

    // Text: a heading for each address, the reason for the failed one and a summary.
    let (code, stdout, _) = cli(&args);
    assert_eq!(code, Some(3));
    for text in [
        "Address 1 of 3",
        "Address 3 of 3",
        t("scan.notChecked"),
        t("error.connection"),
        t("scan.title"),
        "Addresses: 3 · checked: 2 · not checked: 1",
        t("scan.incompleteTitle"),
    ] {
        assert!(stdout.contains(text), "{text}\n{stdout}");
    }

    // Markdown and HTML: a summary table, then a section for each address.
    let page = directory.path().join("scan.html");
    let (code, _, _) = cli(&[&args[..], &["--html", "--output", page.to_str().unwrap()]].concat());
    assert_eq!(code, Some(3));
    let html = std::fs::read_to_string(&page).unwrap();
    assert!(html.contains("<a href=\"#address-3\">"));
    assert!(html.contains("id=\"address-3-check-csp\""));
    assert!(!html.contains("id=\"check-csp\""));
    let (code, markdown, _) = cli(&[&args[..], &["--markdown"]].concat());
    assert_eq!(code, Some(3));
    assert!(markdown.contains("## Address 2 of 3"));
    assert!(markdown.contains("### Checks"));
    assert!(markdown.contains(&format!("| 2 | `{down}` | ▲ Not checked |")));
    // The overview counts the same groups as the result of each address.
    let counts = overview_counts(&entries[0]["report"]);
    assert!(counts.contains(" · "), "{counts}");
    assert!(
        markdown.contains(&format!("| 1 | `{first}` | {counts} |")),
        "{counts}\n{markdown}"
    );

    // The two reachable addresses were requested four times, in list order.
    let requested = worker.join().unwrap();
    assert_eq!(requested.len(), 8);
    for pair in requested.chunks(2) {
        assert_eq!(
            pair,
            [
                "GET / HTTP/1.1",
                "GET /login?session=private-canary HTTP/1.1"
            ]
        );
    }
}

#[test]
fn an_address_list_file_names_the_line_at_fault_before_any_request() {
    let t = header_audit::text::english;
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let host = trap.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let list = directory.path().join("private-list.txt");
    let output = directory.path().join("report.json");
    let list_arg = list.to_str().unwrap();
    let output_arg = output.to_str().unwrap();
    let error_line = |line: usize, key: &str| {
        t("cli.lineError")
            .replace("{line}", &line.to_string())
            .replace("{message}", t(key))
    };
    for (contents, expected) in [
        (
            format!(
                "# pages\n\nhttps://{host}/a\n  https://{host}/b?x=1  \nhttps://{host}/a#again\n"
            ),
            error_line(5, "error.addressRepeated"),
        ),
        (
            format!("https://{host}/a\r\n\r\nftp://{host}/b\r\n"),
            error_line(3, "error.invalidUrl"),
        ),
        (
            "# nothing yet\n\n".to_owned(),
            t("error.addressListEmpty").to_owned(),
        ),
        (
            (0..=20).map(|n| format!("https://{host}/{n}\n")).collect(),
            t("error.addressListLimit").to_owned(),
        ),
    ] {
        std::fs::write(&list, contents).unwrap();
        let (code, stdout, stderr) = cli(&["--url-list", list_arg, "--json"]);
        assert_eq!((code, stdout.as_str()), (Some(2), ""));
        assert_eq!(stderr.trim_end(), expected);
    }
    // The plan lists the addresses as the report will name them.
    std::fs::write(
        &list,
        format!("\u{feff}https://{host}/a\n# skip\nhttps://{host}/b?x=1\n"),
    )
    .unwrap();
    let (code, stdout, _) = cli(&[
        "--url-list",
        list_arg,
        "--json",
        "--output",
        output_arg,
        "--dry-run",
    ]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains(&format!(
            "Addresses (2):\n  1. https://{host}/a\n  2. https://{host}/b\n"
        )),
        "{stdout}"
    );
    assert!(!stdout.contains("x=1"));
    // Addresses come from the arguments or from a file, never both.
    let (code, _, stderr) = cli(&[&format!("https://{host}/c"), "--url-list", list_arg]);
    assert_eq!((code, stderr.trim_end()), (Some(2), t("error.arguments")));
    let (code, _, stderr) = cli(&["--url-list", list_arg, "--url-list", list_arg]);
    assert_eq!((code, stderr.trim_end()), (Some(2), t("error.arguments")));
    let (code, _, stderr) = cli(&[
        "--url-list",
        directory.path().join("missing").to_str().unwrap(),
    ]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.addressListRead"))
    );
    // Positional addresses are counted from one.
    let (code, _, stderr) = cli(&[&format!("https://{host}/a"), "not a url"]);
    assert_eq!(
        (code, stderr.trim_end().to_owned()),
        (
            Some(2),
            t("cli.addressError")
                .replace("{position}", "2")
                .replace("{message}", t("error.invalidUrl"))
        )
    );
    // A token never goes to a second origin, and stdin is not read.
    let output = complete_with_open_stdin(
        &[
            &format!("https://{host}/a"),
            &format!("https://localhost:{}/b", host.port()),
            "--bearer-stdin",
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim_end(),
        t("cli.addressError")
            .replace("{position}", "2")
            .replace("{message}", t("error.bearerOneOrigin"))
    );
    assert!(!std::path::Path::new(output_arg).exists());
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn accepted_warnings_of_a_project_keep_the_gate_open_until_their_last_day() {
    use serde_json::{Value, json};
    let t = header_audit::text::english;
    const PLAIN: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const REJECTED_COOKIE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: __Host-sid=private-canary; Secure; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    static RESPONSES: [&str; 5] = [PLAIN, PLAIN, PLAIN, REJECTED_COOKIE, REJECTED_COOKIE];
    let (server, worker) = serve_in_order(&RESPONSES);
    let page = format!("{server}/");
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    let (baseline, project, cookie) = (
        path("baseline.json"),
        path("shop.json"),
        path("cookie.json"),
    );
    let warnings = |bytes: &[u8]| -> Vec<(String, String)> {
        report_of(bytes)["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["status"] == "warning")
            .map(|finding| {
                let text = |name: &str| finding[name].as_str().unwrap().to_owned();
                (text("id"), text("detailKey"))
            })
            .collect()
    };
    let accept = |found: &[(String, String)], last_day: &str| -> Vec<Value> {
        found
            .iter()
            .map(|(check, detail)| {
                json!({"check": check, "detail": detail, "address": page, "reason": "Known.", "lastDay": last_day})
            })
            .collect()
    };
    let write_project = |accepted: Vec<Value>| {
        let file = json!({"schemaVersion": 1, "addresses": [page], "acceptedWarnings": accepted});
        std::fs::write(&project, serde_json::to_vec(&file).unwrap()).unwrap();
    };

    let (code, _, _) = cli(&[&page, "--json", "--output", &baseline]);
    assert_eq!(code, Some(1));
    let known = warnings(&std::fs::read(&baseline).unwrap());
    assert!(known.len() > 1, "{known:?}");
    let count = known.len().to_string();

    // Every warning accepted: exit 0, each says so, and one more that matches nothing
    // is named as possibly not needed any more.
    let mut accepted = accept(&known, "9999-12-31");
    let unused = json!({"check": "hsts", "detail": known[0].1, "reason": "Old."});
    accepted.push(unused.clone());
    write_project(accepted);
    let (code, stdout, stderr) = cli(&["--project", &project]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(
        stdout
            .matches(&format!("|  {}\n", t("accepted.tag")))
            .count(),
        known.len()
    );
    assert_eq!(
        stdout
            .matches(&t("accepted.through").replace("{lastDay}", "9999-12-31"))
            .count(),
        known.len()
    );
    assert!(
        stdout.contains(
            &t("accepted.summary")
                .replace("{accepted}", &count)
                .replace("{warnings}", &count)
        )
    );
    // With every warning accepted, the answer suggests none to start with and says why.
    assert!(!stdout.contains(t("summary.startWith")), "{stdout}");
    assert!(
        stdout.contains(
            &t("accepted.pageSummary")
                .replace("{accepted}", &count)
                .replace("{warnings}", &count)
        ),
        "{stdout}"
    );
    let position = (known.len() + 1).to_string();
    assert!(
        stdout.contains(&format!(
            "Accepted warning {position} ({}, {})",
            t("check.hsts"),
            t("accepted.everyAddress")
        )),
        "{stdout}"
    );

    // After its last day an accepted warning no longer keeps the gate open. The report
    // file is unchanged evidence, and stderr says why the exit code is what it is.
    let mut accepted = accept(&known, "9999-12-31");
    accepted[0]["lastDay"] = json!("2000-01-01");
    write_project(accepted);
    let (code, stdout, stderr) = cli(&["--project", &project, "--json"]);
    assert_eq!(code, Some(1), "{stderr}");
    let report = stdout.into_bytes();
    assert_eq!(warnings(&report), known);
    let fewer = (known.len() - 1).to_string();
    assert!(
        stderr.contains(
            &t("accepted.summary")
                .replace("{accepted}", &fewer)
                .replace("{warnings}", &count)
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("had its last day on 2000-01-01"),
        "{stderr}"
    );
    let (code, stdout, _) = cli(&["--project", &project, "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(&t("cli.dryRunAccepted").replace("{count}", &count)));
    assert!(stdout.contains(&t("cli.dryRunAcceptedEnded").replace("{count}", "1")));

    // Against a baseline, a new warning the project accepts does not fail the gate.
    write_project(accept(&known, "9999-12-31"));
    let (code, _, stderr) = cli(&["--project", &project, "--json", "--output", &cookie]);
    assert_eq!(code, Some(1), "{stderr}");
    let all = warnings(&std::fs::read(&cookie).unwrap());
    let new: Vec<_> = all
        .iter()
        .filter(|warning| !known.contains(warning))
        .cloned()
        .collect();
    assert_eq!(new.len(), 1, "{all:?}");
    write_project(accept(&all, "9999-12-31"));
    let (code, stdout, stderr) = cli(&["--project", &project, "--baseline", &baseline]);
    worker.join().unwrap();
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!("|  {}", t("compare.newWarningAccepted"))),
        "{stdout}"
    );
    assert!(stdout.contains(&t("compare.newWarnings").replace("{count}", "1")));
    assert!(stdout.contains(&t("compare.acceptedNew").replace("{count}", "1")));
    assert!(!stdout.contains("private-canary"));
}

#[test]
fn a_project_file_saves_and_runs_the_same_scan() {
    let t = header_audit::text::english;
    static PAGES: [&str; 2] = [SCAN_PAGE; 2];
    let (server, worker) = serve_recording(&PAGES);
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("shop.json");
    let project_arg = project.to_str().unwrap();
    let first = format!("{server}/");
    let search = format!("{server}/search?q=kept#dropped");

    // Saving sends nothing, reads no token and keeps each URL as it will be requested.
    let (code, stdout, stderr) = cli(&[&first, &search, "--save-project", project_arg]);
    assert_eq!(
        (code, stdout.as_str(), stderr.trim_end()),
        (Some(0), "", t("cli.projectSaved"))
    );
    let saved = std::fs::read_to_string(&project).unwrap();
    assert_eq!(
        saved,
        format!(
            "{{\n  \"schemaVersion\": 1,\n  \"addresses\": [\n    \"{first}\",\n    \"{server}/search?q=kept\"\n  ],\n  \"authentication\": \"none\",\n  \"probeHttp3\": false,\n  \"acceptedWarnings\": []\n}}\n"
        )
    );
    let (code, _, stderr) = cli(&[&first, "--save-project", project_arg]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.projectExists"))
    );
    assert_eq!(std::fs::read_to_string(&project).unwrap(), saved);

    // The preview checks the project without a request.
    let (code, stdout, _) = cli(&["--project", project_arg, "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains(&format!(
            "Addresses (2):\n  1. {first}\n  2. {server}/search\n"
        )),
        "{stdout}"
    );
    assert!(stdout.contains("Project file (escaped)") && stdout.contains(t("cli.dryRunText")));

    // Running it requests the saved URLs, query included, in order.
    let (code, report, stderr) = cli(&["--project", project_arg, "--json"]);
    assert!(matches!(code, Some(0 | 1)), "{stderr}");
    let scan: serde_json::Value = serde_json::from_str(&report).unwrap();
    let addresses: Vec<_> = scan["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["address"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(addresses, [first.clone(), format!("{server}/search")]);
    assert_eq!(
        worker.join().unwrap(),
        ["GET / HTTP/1.1", "GET /search?q=kept HTTP/1.1"]
    );

    // A report and a project each say what the other file is.
    let report_path = directory.path().join("report.json");
    std::fs::write(&report_path, &report).unwrap();
    let (code, _, stderr) = cli(&["--project", report_path.to_str().unwrap()]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.projectIsReport"))
    );
    let (code, _, stderr) = cli(&["--report", project_arg]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.importIsProject"))
    );
}

/// The message names the setting, the line or the address, before any request.
#[test]
fn a_broken_project_file_says_where_its_problem_is() {
    let t = header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let broken = directory.path().join("broken.json");
    let broken_arg = broken.to_str().unwrap();
    let address_error = |position: &str, key: &str| {
        t("project.addressError")
            .replace("{position}", position)
            .replace("{message}", t(key))
    };
    for (contents, extra, expected) in [
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/"],"probeHTTP3":true}"#,
            None,
            t("error.projectUnknown").replace("{setting}", "probeHTTP3"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/","ftp://a.test/"]}"#,
            None,
            address_error("2", "error.invalidUrl"),
        ),
        (
            "{\n  \"schemaVersion\": 1,\n  \"addresses\": [\"a.test\"],,\n}",
            None,
            t("error.projectSyntax").replace("{line}", "3"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/"]}"#,
            Some("--bearer-stdin"),
            t("error.projectNoToken").to_owned(),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/"],"authentication":"bearer"}"#,
            None,
            t("error.projectToken").to_owned(),
        ),
    ] {
        std::fs::write(&broken, contents).unwrap();
        let mut args = vec!["--project", broken_arg, "--json"];
        args.extend(extra);
        let (code, stdout, stderr) = cli(&args);
        assert_eq!((code, stdout.as_str()), (Some(2), ""), "{contents}");
        assert_eq!(stderr.trim_end(), expected);
    }
}

#[test]
fn a_project_is_the_only_source_of_its_addresses_and_settings() {
    let t = header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("shop.json");
    let project_arg = project.to_str().unwrap();
    let (code, _, stderr) = cli(&["https://a.test/", "--save-project", project_arg]);
    assert_eq!(code, Some(0), "{stderr}");
    let other = directory.path().join("other.json");
    for args in [
        vec!["--project", project_arg, "https://a.test/"],
        vec!["--project", project_arg, "--probe-http3"],
        vec!["--project", project_arg, "--url-list", project_arg],
        vec![
            "--project",
            project_arg,
            "--save-project",
            other.to_str().unwrap(),
        ],
        vec![
            "https://a.test/",
            "--save-project",
            other.to_str().unwrap(),
            "--json",
        ],
        vec![
            "https://a.test/",
            "--save-project",
            other.to_str().unwrap(),
            "--dry-run",
        ],
        vec!["--report", project_arg, "--project", project_arg],
        vec!["--project", "--json"],
        // Looking for exposed files is turned on for each run and never saved.
        vec![
            "https://a.test/",
            "--exposed-files",
            "--save-project",
            other.to_str().unwrap(),
        ],
        vec!["--report", project_arg, "--exposed-files"],
        // So is the question about the preload list.
        vec![
            "https://a.test/",
            "--preload-list",
            "--save-project",
            other.to_str().unwrap(),
        ],
        vec!["--report", project_arg, "--preload-list"],
        vec![
            "https://a.test/",
            "--preload-list",
            "--save-url-list",
            other.to_str().unwrap(),
        ],
    ] {
        let (code, _, stderr) = cli(&args);
        assert_eq!(
            (code, stderr.trim_end()),
            (Some(2), t("error.arguments")),
            "{args:?}"
        );
    }
    assert!(!other.exists());
}
