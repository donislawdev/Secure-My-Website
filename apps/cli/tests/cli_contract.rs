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
