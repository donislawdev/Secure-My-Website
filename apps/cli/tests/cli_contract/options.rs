//! Options, exit codes and which channel each output goes to.

use crate::support::{
    asks_for_action, audited_output, audited_response, cli, complete_with_open_stdin, report_of,
    scan_bytes,
};
use std::process::Command;

#[test]
fn a_failed_https_audit_only_probes_the_entered_origin_when_requested() {
    // A port free for both. Windows keeps whole ranges of UDP ports for itself.
    let (addr, udp) = std::iter::repeat_with(|| {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        std::net::UdpSocket::bind(addr).ok().map(|udp| (addr, udp))
    })
    .take(20)
    .flatten()
    .next()
    .unwrap();
    udp.set_nonblocking(true).unwrap();
    let url = format!("https://{addr}/private-canary");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
            .args(args)
            .output()
            .unwrap()
    };
    let normal = run(&[&url]);
    assert_eq!(normal.status.code(), Some(2));
    assert_eq!(
        udp.recv(&mut [0; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let explicit = run(&[&url, "--probe-http3", "--json"]);
    assert_eq!(explicit.status.code(), Some(2));
    assert!(explicit.stdout.is_empty());
    let text = String::from_utf8(explicit.stderr).unwrap();
    assert!(text.contains("HTTP/3 availability on the entered HTTPS host and port: Not confirmed within the time limit"));
    assert!(!text.contains("private-canary"));
    assert!(udp.recv(&mut [0; 2048]).unwrap() > 0);
}

#[test]
fn help_and_invalid_arguments_work_without_a_network_request() {
    let help = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout).unwrap().contains("--json"));
    assert!(help.stderr.is_empty());
    let invalid = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args(["--unknown", "private-canary"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(
        !String::from_utf8(invalid.stderr)
            .unwrap()
            .contains("private-canary")
    );
}

#[test]
fn version_names_the_program_and_every_file_format() {
    let output = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "secure-my-website {}\nReport format: {}\nProject file format: {}\n",
            env!("CARGO_PKG_VERSION"),
            header_audit::scan::SCHEMA_VERSION,
            header_audit::project::PROJECT_SCHEMA_VERSION
        )
    );
}

#[test]
fn redirect_loops_report_a_safe_error_and_do_not_publish_partial_results() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("audit.json");
    let output = audited_response(
        &["--json"],
        Some(&path),
        "HTTP/1.1 302 Found\r\nLocation: #private-fragment\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("already requested in this audit"));
    assert!(!message.contains("private-"));
    assert!(!path.exists());
}

#[test]
fn status_filter_keeps_hidden_warnings_in_the_live_exit_code() {
    // A named server and the old filter header keep disclosure and outdated
    // headers from passing, so no check passes.
    let output = audited_response(
        &["--status", "pass"],
        None,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: fixture\r\nX-XSS-Protection: 1\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("In order - showing 0 of 27 checks."));
    assert!(!text.contains("Warnings in the full report: 0."));
    assert!(text.contains("Warnings in the full report:"));
    assert!(!text.contains("What to do:"));
    assert!(!text.contains("private-canary"));
}

#[test]
fn every_status_filters_saved_findings_in_priority_order_without_rewriting_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.json");
    let original = audited_output(&["--json"], None);
    assert_eq!(original.status.code(), Some(1));
    let mut report: serde_json::Value = report_of(&original.stdout);
    let findings = report["findings"].as_array_mut().unwrap();
    findings.reverse();
    for (finding, status) in findings.iter_mut().zip([
        "notApplicable",
        "pass",
        "review",
        "info",
        "warning",
        "pass",
        "notApplicable",
        "warning",
        "info",
        "review",
        "notApplicable",
        "notApplicable",
        "pass",
        "info",
        "review",
        "pass",
        "notApplicable",
        "info",
        "review",
        "info",
        "review",
        "notApplicable",
        "info",
        "pass",
        "review",
        "notApplicable",
        "info",
    ]) {
        finding["status"] = status.into();
    }
    assert_eq!(findings.len(), 27, "every finding gets a status above");
    let bytes = scan_bytes(&report);
    std::fs::write(&path, &bytes).unwrap();
    for (argument, recorded, label) in [
        ("pass", "pass", "In order"),
        ("warning", "warning", "To fix"),
        ("review", "review", "Worth a look"),
        ("info", "info", "Information"),
        ("not-applicable", "notApplicable", "Not applicable"),
    ] {
        let result = complete_with_open_stdin(
            &["--status", argument, "--report", path.to_str().unwrap()],
            b"",
        );
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stderr.is_empty());
        let text = String::from_utf8(result.stdout).unwrap();
        // Within a status the most serious result comes first, then the file order.
        let mut matching: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["status"] == recorded)
            .collect();
        matching.sort_by_key(|f| {
            std::cmp::Reverse(header_audit::render::weight(
                f["detailKey"].as_str().unwrap(),
            ))
        });
        let expected: Vec<_> = matching
            .iter()
            .map(|f| header_audit::text::english(f["titleKey"].as_str().unwrap()))
            .collect();
        // The checks come under the heading of their group, each title indented by
        // two spaces. A folded group holds several statuses, so each title names its own.
        let mark = header_audit::render::status_marks()
            .iter()
            .find(|mark| serde_json::to_value(mark.status).unwrap() == recorded)
            .unwrap();
        let (heading, suffix) = if mark.folded {
            (
                format!("Nothing to do ({})", expected.len()),
                format!("  ({} {label})", mark.text),
            )
        } else {
            (
                format!("{} {label} ({})", mark.text, expected.len()),
                String::new(),
            )
        };
        let lines: Vec<_> = text.lines().collect();
        let start = lines.iter().position(|line| *line == heading).unwrap() + 1;
        let end = lines
            .iter()
            .position(|line| *line == "Technical details")
            .unwrap();
        let rows: Vec<_> = lines[start..end]
            .iter()
            .filter_map(|line| line.strip_prefix("  "))
            .filter(|line| !line.starts_with(' '))
            .map(|line| line.strip_suffix(suffix.as_str()).unwrap())
            .collect();
        assert_eq!(rows, expected);
        assert!(text.starts_with("Saved report - read only."));
        assert!(text.contains(&format!(
            "showing {} of 27 checks. Warnings in the full report: 2.",
            rows.len()
        )));
        let asking = if asks_for_action(&recorded.into()) {
            rows.len()
        } else {
            0
        };
        assert_eq!(text.matches("What to do:").count(), asking);
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    for finding in report["findings"].as_array_mut().unwrap() {
        finding["status"] = "pass".into();
    }
    std::fs::write(&path, scan_bytes(&report)).unwrap();
    let empty = complete_with_open_stdin(
        &["--report", path.to_str().unwrap(), "--status", "warning"],
        b"",
    );
    assert_eq!(empty.status.code(), Some(0));
    assert!(
        String::from_utf8(empty.stdout)
            .unwrap()
            .contains("showing 0 of 27 checks. Warnings in the full report: 0.")
    );
}

#[test]
fn markdown_stdout_and_file_exports_preserve_exit_codes_and_separate_channels() {
    let stdout = audited_output(&["--markdown", "--output", "-"], None);
    assert_eq!(stdout.status.code(), Some(1));
    assert!(stdout.stderr.is_empty());
    let text = String::from_utf8(stdout.stdout).unwrap();
    assert!(text.starts_with("# Security header report\n"));
    // The checks in groups, then the technical details.
    assert_eq!(
        text.lines()
            .filter(|l| l.starts_with("## "))
            .collect::<Vec<_>>(),
        ["## Checks", "## Technical details"]
    );
    assert!(!text.contains("private-canary"));
    let directory = tempfile::tempdir().unwrap();
    for format in ["--json", "--markdown"] {
        let path = directory.path().join(format);
        let saved = audited_output(&[format], Some(&path));
        assert_eq!(saved.status.code(), Some(1));
        assert!(saved.stdout.is_empty());
        assert_eq!(
            String::from_utf8(saved.stderr).unwrap().trim(),
            "Report saved."
        );
        let contents = std::fs::read(&path).unwrap();
        if format == "--json" {
            let json: serde_json::Value = report_of(&contents);
            assert_eq!(json["authentication"], "none");
            assert_eq!(
                json["findings"].as_array().unwrap().len(),
                header_audit::check_ids().len()
            );
        }
        let repeated = audited_output(&[format], Some(&path));
        assert_eq!(repeated.status.code(), Some(2));
        assert!(repeated.stdout.is_empty());
        assert!(
            String::from_utf8(repeated.stderr)
                .unwrap()
                .contains("already exists")
        );
        assert_eq!(std::fs::read(path).unwrap(), contents);
    }
}

#[test]
fn invalid_export_options_and_dry_run_do_not_make_requests_or_create_files() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!(
        "http://{}/secret?token=private-canary",
        trap.local_addr().unwrap()
    );
    for args in [
        vec!["--json", "--markdown"],
        vec!["--json", "--json"],
        vec!["--json", "--output"],
        vec!["--output", "report.json"],
        vec!["--json", "--output", "--markdown"],
        vec!["--json", "--dry-run"],
        vec!["--json", "--output", "a", "--output", "b"],
        vec!["--status"],
        vec!["--status", "private-canary"],
        vec!["--status", "review", "--status", "review"],
        vec!["--status", "warning", "--markdown"],
        vec!["--json", "--status", "info", "--output", "-"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
            .arg(&url)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("private-canary")
        );
    }
    let directory = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg(&url)
        .args(["--json", "--dry-run", "--output"])
        .arg(directory.path().join("report.json"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    assert!(result.stderr.is_empty());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("no requests sent and no files created"));
    assert!(!text.contains("private-canary"));
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    // Without a report format the preview describes text output.
    for args in [vec!["--dry-run"], vec!["--status", "pass", "--dry-run"]] {
        let (code, stdout, stderr) = cli(&[&[url.as_str()][..], &args].concat());
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
        assert!(stdout.contains(header_audit::text::english("cli.dryRunText")));
        assert!(!stdout.contains("private-canary"));
    }
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn json_audit_uses_stdout_and_reports_warnings_with_exit_one() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut b = [0; 4096];
        let _ = s.read(&mut b).unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let output = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args([&format!("http://{address}/?token=private-canary"), "--json"])
        .output()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let json: serde_json::Value = report_of(&output.stdout);
    assert_eq!(json["authentication"], "none");
    assert_eq!(
        json["findings"].as_array().unwrap().len(),
        header_audit::check_ids().len()
    );
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("private-canary")
    );
}
