//! Reports opened from a file, without any request.

use crate::support::{
    SCAN_PAGE, audited_response, complete_with_open_stdin, report_of, scan_bytes,
};
use std::process::{Command, Stdio};

#[test]
fn saved_settings_match_the_live_response_and_token_export_requires_a_named_file() {
    let r = audited_response(
        &["--json"],
        None,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nPermissions-Policy: camera=(), microphone=*, geolocation=self\r\nAccess-Control-Allow-Origin: https://client.test\r\nVary: Origin\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(r.status.code(), Some(1));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("details.json");
    std::fs::write(&path, r.stdout).unwrap();
    let opened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let text = String::from_utf8(opened.stdout).unwrap();
    for setting in [
        "Camera: No origins ()",
        "Microphone: Any origin (*)",
        "https://client.test",
        "Origin listed",
    ] {
        assert!(text.contains(setting), "{setting}");
    }
    for args in [
        vec![
            "https://example.test",
            "--bearer-stdin",
            "--json",
            "--include-token",
        ],
        vec![
            "https://example.test",
            "--bearer-stdin",
            "--markdown",
            "--include-token",
            "--output",
            "-",
        ],
        vec![
            "https://example.test",
            "--json",
            "--include-token",
            "--output",
            "unused.json",
        ],
    ] {
        let rejected = complete_with_open_stdin(&args, b"");
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
    }
}

#[test]
fn response_protocol_and_optional_probe_survive_export_and_offline_viewing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.json");
    for (response, args, version, probe) in [
        (
            "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
            vec!["--json"],
            "HTTP/1.0",
            "notTested",
        ),
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            vec!["--json", "--probe-http3"],
            "HTTP/1.1",
            "requiresHttps",
        ),
    ] {
        let result = audited_response(&args, None, response);
        assert_eq!(result.status.code(), Some(1));
        let mut report: serde_json::Value = report_of(&result.stdout);
        assert_eq!(report["httpVersion"], version);
        assert_eq!(report["http3Probe"], probe);
        std::fs::write(&path, &result.stdout).unwrap();
        let view = |args: &[&str]| complete_with_open_stdin(args, b"");
        let open = ["--report", path.to_str().unwrap()];
        let text = String::from_utf8(view(&open).stdout).unwrap();
        let fact = |text: &str, label: &str| {
            text.lines()
                .find(|line| line.trim_start().starts_with(label))
                .map(|line| line.trim_start()[label.len()..].trim().to_owned())
                .unwrap()
        };
        assert_eq!(fact(&text, "Response protocol"), version);
        let rejected = view(&["--report", open[1], "--probe-http3"]);
        assert!(rejected.stdout.is_empty());
        assert_eq!(rejected.status.code(), Some(2));
        // A version this build does not name is reported as such. The probe result is required.
        let object = report.as_object_mut().unwrap();
        object.remove("httpVersion");
        std::fs::write(&path, scan_bytes(&report)).unwrap();
        let unnamed = String::from_utf8(view(&open).stdout).unwrap();
        assert_eq!(fact(&unnamed, "Response protocol"), "Unrecognized version");
        report.as_object_mut().unwrap().remove("http3Probe");
        std::fs::write(&path, scan_bytes(&report)).unwrap();
        let incomplete = view(&open);
        assert!(incomplete.stdout.is_empty());
        assert_eq!(incomplete.status.code(), Some(2));
    }
}

#[test]
fn saved_report_viewing_is_offline_read_only_and_does_not_read_stdin() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-path-canary.json");
    let findings: Vec<_> = header_audit::check_ids()
        .iter()
        .map(|id| serde_json::json!({"id":id, "titleKey":format!("check.{id}"),
            "status":"review", "detailKey":"detail.redirectStopped", "guidanceKey":"guidance.redirect"}))
        .collect();
    let mut value = serde_json::json!({
        "schemaVersion": 3, "authentication": "bearer", "settings": {"facts": []},
        "origin": format!("https://{}", trap.local_addr().unwrap()), "http3Probe": "notTested",
        "httpStatus": 200, "redirectsFollowed": 0, "redirectStopped": false,
        "headerCount": 0, "elapsedMs": 0, "unknownToken": "private-token-canary",
        "findings": findings
    });
    for expected_code in [0, 1] {
        if expected_code == 1 {
            value["findings"][0]["status"] = serde_json::json!("warning");
        }
        let original = scan_bytes(&value);
        std::fs::write(&path, &original).unwrap();
        let output = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
        assert_eq!(output.status.code(), Some(expected_code));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.starts_with("Saved report - read only."));
        assert!(text.contains("No website request was made"));
        assert_eq!(
            text.matches("What to do:").count(),
            header_audit::check_ids().len()
        );
        assert!(!text.contains("private-token-canary"));
        assert!(!text.contains("private-path-canary"));
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    for flags in [
        vec!["--json"],
        vec!["--markdown"],
        vec!["--bearer-stdin"],
        vec!["--dry-run"],
        vec!["--output", "new.json"],
        vec!["https://example.test"],
        vec!["--report", "other.json"],
    ] {
        let mut args = vec!["--report", path.to_str().unwrap()];
        args.extend(flags);
        let output = complete_with_open_stdin(&args, b"");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains("usage"));
    }
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn saved_report_errors_do_not_echo_paths_or_file_content() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-path-canary.json");
    for bytes in [b"private-content-canary".to_vec(), vec![b' '; 65_537]] {
        std::fs::write(&path, bytes).unwrap();
        let output = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!error.contains("canary"));
        assert!(error.contains("report"));
    }
    let output = complete_with_open_stdin(&["--report", directory.path().to_str().unwrap()], b"");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn non_success_context_survives_filtering_and_offline_viewing() {
    let notice =
        |status| header_audit::text::english("app.statusNotice").replace("{status}", status);
    let directory = tempfile::tempdir().unwrap();
    let saved_path = directory.path().join("unavailable.json");
    let unavailable =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";
    for (response, status, expected) in [
        (unavailable, "503", true),
        (
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
            "404",
            true,
        ),
        ("HTTP/1.1 204 No Content\r\n\r\n", "204", false),
        (
            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
            "302",
            false,
        ),
    ] {
        let live = audited_response(&["--status", "pass"], None, response);
        assert_eq!(live.status.code(), Some(1));
        assert!(live.stderr.is_empty());
        assert_eq!(
            String::from_utf8(live.stdout)
                .unwrap()
                .contains(&notice(status)),
            expected
        );
    }
    let export = audited_response(&["--json"], Some(&saved_path), unavailable);
    assert_eq!(export.status.code(), Some(1));
    let saved = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg("--report")
        .arg(saved_path)
        .output()
        .unwrap();
    assert_eq!(saved.status.code(), Some(1));
    let text = String::from_utf8(saved.stdout).unwrap();
    assert!(text.contains(&notice("503")));
}

/// The text waits in a buffer until it is long enough, so a short one fails only when the
/// program hands over the rest at the end.
#[test]
fn a_result_that_nobody_can_read_ends_with_an_error() {
    let live = audited_response(&["--json"], None, SCAN_PAGE);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.json");
    std::fs::write(&path, live.stdout).unwrap();
    let path = path.to_str().unwrap();
    for (args, readable) in [
        (vec!["--report", path], 1),
        (vec!["--report", path, "--bug-report", "framing"], 1),
        (vec!["--report", path, "--compare", path], 0),
    ] {
        let run = |stdout: Stdio| {
            Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
                .args(&args)
                .stdout(stdout)
                .output()
                .unwrap()
        };
        assert_eq!(
            run(Stdio::piped()).status.code(),
            Some(readable),
            "{args:?}"
        );
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let closed = run(writer.into());
        assert_eq!(closed.status.code(), Some(2), "{args:?}");
        let error = String::from_utf8(closed.stderr).unwrap();
        assert_eq!(
            error.trim_end(),
            header_audit::text::english("error.output")
        );
    }
}
