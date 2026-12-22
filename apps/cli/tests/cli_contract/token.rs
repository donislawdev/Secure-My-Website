//! A token is read only when it is sent, and never shown.

use crate::support::complete_with_open_stdin;
use std::process::Command;

#[test]
fn bearer_preview_and_cleartext_rejection_do_not_read_stdin_or_connect() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let address = trap.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.json");
    let preview = complete_with_open_stdin(
        &[
            &format!("https://{address}/account?key=private-canary"),
            "--bearer-stdin",
            "--json",
            "--output",
            path.to_str().unwrap(),
            "--dry-run",
        ],
        b"",
    );
    assert!(preview.status.success());
    assert!(preview.stderr.is_empty());
    let text = String::from_utf8(preview.stdout).unwrap();
    assert!(text.contains("No token is read"));
    assert!(text.contains("Bearer token"));
    assert!(text.contains(&format!("  1. https://{address}/account\n")));
    assert!(!text.contains("private-canary"));
    assert!(!path.exists());
    let rejection =
        complete_with_open_stdin(&[&format!("http://{address}"), "--bearer-stdin"], b"");
    assert_eq!(rejection.status.code(), Some(2));
    assert!(rejection.stdout.is_empty());
    assert!(
        String::from_utf8(rejection.stderr)
            .unwrap()
            .contains("require an HTTPS address")
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn bearer_validation_does_not_echo_secrets_or_connect() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("https://{}", trap.local_addr().unwrap());
    let rejected = complete_with_open_stdin(&[&url, "--bearer-stdin"], b"Bearer private-canary\n");
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    let error = String::from_utf8(rejected.stderr).unwrap();
    assert!(error.contains("raw Bearer token"));
    assert!(!error.contains("private-canary"));
    for args in [
        vec!["--bearer-stdin", "--bearer-stdin"],
        vec!["--bearer-stdin", "private-canary"],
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
    let invalid_filter =
        complete_with_open_stdin(&[&url, "--bearer-stdin", "--status", "private-canary"], b"");
    assert_eq!(invalid_filter.status.code(), Some(2));
    assert!(invalid_filter.stdout.is_empty());
    assert!(
        !String::from_utf8(invalid_filter.stderr)
            .unwrap()
            .contains("private-canary")
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
