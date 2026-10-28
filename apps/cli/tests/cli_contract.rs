use std::process::Command;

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

fn audited_output(arguments: &[&str], path: Option<&std::path::Path>) -> std::process::Output {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            request.push(byte[0]);
            assert!(request.len() < 8192);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_secure-my-website"));
    command
        .arg(format!(
            "http://{address}/private-path?token=private-canary"
        ))
        .args(arguments);
    if let Some(path) = path {
        command.arg("--output").arg(path);
    }
    let output = command.output().unwrap();
    worker.join().unwrap();
    output
}

#[test]
fn markdown_stdout_and_file_exports_preserve_exit_codes_and_separate_channels() {
    let stdout = audited_output(&["--markdown", "--output", "-"], None);
    assert_eq!(stdout.status.code(), Some(1));
    assert!(stdout.stderr.is_empty());
    let text = String::from_utf8(stdout.stdout).unwrap();
    assert!(text.starts_with("# Response header audit\n"));
    assert_eq!(text.lines().filter(|l| l.starts_with("## ")).count(), 8);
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
            let json: serde_json::Value = serde_json::from_slice(&contents).unwrap();
            assert_eq!(json["schemaVersion"], 1);
            assert_eq!(json["findings"].as_array().unwrap().len(), 8);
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
        vec!["--dry-run"],
        vec!["--json", "--output", "a", "--output", "b"],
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
        .arg(url)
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
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["findings"].as_array().unwrap().len(), 8);
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("private-canary")
    );
}
