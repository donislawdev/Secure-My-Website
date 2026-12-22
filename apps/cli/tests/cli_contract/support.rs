//! Running the program, sites on this computer that answer it, and reading its reports.

use std::process::Command;

/// Runs the program and checks that it never prints the names of the report files.
pub(crate) fn cli_without_paths(args: &[&str]) -> (Option<i32>, String, String) {
    let (code, stdout, stderr) = cli(args);
    assert!(!stdout.contains("private-"), "{stdout}");
    (code, stdout, stderr)
}

pub(crate) fn complete_with_open_stdin(args: &[&str], input: &[u8]) -> std::process::Output {
    use std::{
        io::Write,
        process::Stdio,
        time::{Duration, Instant},
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    stdin.flush().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= until {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("CLI waited for stdin EOF or made an unexpected request");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

pub(crate) fn audited_output(
    arguments: &[&str],
    path: Option<&std::path::Path>,
) -> std::process::Output {
    audited_response(
        arguments,
        path,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n",
    )
}

pub(crate) fn audited_response(
    arguments: &[&str],
    path: Option<&std::path::Path>,
    response: &'static str,
) -> std::process::Output {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    server.set_nonblocking(true).unwrap();
    let worker = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match server.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("The fixture did not receive a request: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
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
        let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get "));
        assert!(!request.contains("\r\norigin:"));
        assert!(!request.contains("\r\naccess-control-request-"));
        stream.write_all(response.as_bytes()).unwrap();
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

/// Answers one connection per response, in order, on a loopback port.
pub(crate) fn serve_in_order(
    responses: &'static [&'static str],
) -> (String, std::thread::JoinHandle<()>) {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (address, worker)
}

/// Whether a status from a JSON report asks for action, so its check says what to do.
pub(crate) fn asks_for_action(status: &serde_json::Value) -> bool {
    status == "warning" || status == "review"
}

/// How many checks of a JSON report say what to do in text and Markdown.
pub(crate) fn asking_count(report: &serde_json::Value) -> usize {
    let findings = report["findings"].as_array().unwrap();
    let count = findings
        .iter()
        .filter(|f| asks_for_action(&f["status"]))
        .count();
    assert!(count > 0, "a fixture without problems proves nothing here");
    count
}

pub(crate) fn report_of(bytes: &[u8]) -> serde_json::Value {
    let mut scan: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(scan["schemaVersion"], 3);
    assert_eq!(scan["entries"].as_array().map(Vec::len), Some(1));
    scan["entries"][0]["report"].take()
}

/// Report JSON as the only entry of a saved scan of its origin.
pub(crate) fn scan_bytes(report: &serde_json::Value) -> Vec<u8> {
    let origin = report["origin"].as_str().unwrap_or_default();
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 3,
        "authentication": report["authentication"],
        "entries": [{"address": format!("{origin}/"), "report": report}],
    }))
    .unwrap()
}

pub(crate) const SCAN_PAGE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Answers one connection per response, in order, and returns each request line.
pub(crate) fn serve_recording(
    responses: &'static [&'static str],
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for response in responses {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            lines.push(request.lines().next().unwrap().to_owned());
            stream.write_all(response.as_bytes()).unwrap();
        }
        lines
    });
    (address, worker)
}

/// An HTTP address on a loopback port that refuses connections.
pub(crate) fn refused_address() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/down", listener.local_addr().unwrap());
    drop(listener);
    address
}

pub(crate) fn cli(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// Serves one response per connection, in order, from responses built once the
/// loopback address is known. Returns the request lines received.
pub(crate) fn serve_site(
    build: impl FnOnce(&str) -> Vec<String>,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    let responses = build(&address);
    let worker = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for response in responses {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            lines.push(request.lines().next().unwrap_or_default().to_owned());
            stream.write_all(response.as_bytes()).unwrap();
        }
        lines
    });
    (address, worker)
}

pub(crate) fn http_ok(content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}
