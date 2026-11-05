use header_audit::{AuditError, Status, audit, evaluate, parse_target, validate_headers};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

fn request(stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    for _ in 0..8192 {
        let mut b = [0];
        assert_eq!(stream.read(&mut b).unwrap(), 1);
        bytes.push(b[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            return;
        }
    }
    panic!("fixture request exceeded its limit");
}

fn fixture(response: &'static str) -> (String, thread::JoinHandle<()>) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/private-path?token=private-canary",
        server.local_addr().unwrap()
    );
    let worker = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        request(&mut stream);
        stream.write_all(response.as_bytes()).unwrap();
        // No body is sent. An audit must complete without waiting for it.
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    });
    (url, worker)
}

#[test]
fn local_http_audit_finishes_without_reading_the_body_or_exporting_secrets() {
    let (url, worker) = fixture(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1000000000\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: private-cookie=private-canary\r\n\r\n",
    );
    let report = audit(&url).unwrap();
    worker.join().unwrap();
    assert_eq!(report.findings.len(), 8);
    assert_eq!(report.http_status, 200);
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.id == "nosniff")
            .unwrap()
            .status,
        Status::Pass
    );
    let json = serde_json::to_string(&report).unwrap();
    for secret in [
        "private-canary",
        "private-path",
        "private-cookie",
        "Set-Cookie",
        "token=",
    ] {
        assert!(!json.contains(secret));
    }
    assert!(!report.origin.contains('?'));
}

#[test]
fn foreign_port_redirect_is_not_visited_and_does_not_claim_page_results() {
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let destination = trap.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        request(&mut s);
        write!(s,"HTTP/1.1 302 Found\r\nLocation: http://{destination}/secret\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    let report = audit(&format!("http://{address}/")).unwrap();
    worker.join().unwrap();
    assert!(report.redirect_stopped);
    assert_eq!(report.redirects_followed, 0);
    assert!(
        report
            .findings
            .iter()
            .skip(1)
            .all(|f| f.status == Status::Review)
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn same_origin_redirects_follow_and_loops_stop_at_the_budget() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let worker = thread::spawn(move || {
        for _ in 0..6 {
            let (mut s, _) = server.accept().unwrap();
            request(&mut s);
            s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
    });
    assert_eq!(
        audit(&format!("http://{address}/")).unwrap_err(),
        AuditError::RedirectLimit
    );
    worker.join().unwrap();
}

#[test]
fn target_validation_rejects_credentials_protocols_and_control_characters() {
    for url in [
        "",
        "ftp://example.test",
        "https://user:password@example.test/",
        "http://example.test/\ncanary",
        "file:///etc/passwd",
    ] {
        assert_eq!(parse_target(url).unwrap_err(), AuditError::InvalidUrl);
    }
    assert_eq!(parse_target("example.test").unwrap().scheme(), "https");
    assert_eq!(
        parse_target("http://[::1]:8080/#fragment")
            .unwrap()
            .fragment(),
        None
    );
}

#[test]
fn hsts_uses_the_core_parser_without_guessing_duplicate_field_order() {
    let url = Url::parse("https://example.test/").unwrap();
    let mut headers = HeaderMap::new();
    for (value, status) in [
        ("max-age=31536000; includeSubDomains", Status::Pass),
        ("max-age=0", Status::Warning),
        ("max-age=bad", Status::Warning),
    ] {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_str(value).unwrap(),
        );
        let result = evaluate(&url, 200, &headers, false).unwrap();
        assert_eq!(
            result.iter().find(|f| f.id == "hsts").unwrap().status,
            status
        );
    }
    headers.append(
        "strict-transport-security",
        HeaderValue::from_static("max-age=31536000"),
    );
    assert_eq!(
        evaluate(&url, 200, &headers, false).unwrap()[1].status,
        Status::Review
    );
}

#[test]
fn api_response_and_cors_do_not_turn_missing_document_headers_into_vulnerabilities() {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    headers.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    headers.insert(
        "access-control-allow-credentials",
        HeaderValue::from_static("true"),
    );
    let result = evaluate(
        &Url::parse("https://example.test/").unwrap(),
        200,
        &headers,
        false,
    )
    .unwrap();
    assert_eq!(
        result.iter().find(|f| f.id == "csp").unwrap().status,
        Status::NotApplicable
    );
    assert_eq!(
        result.iter().find(|f| f.id == "framing").unwrap().status,
        Status::NotApplicable
    );
    assert_eq!(
        result.iter().find(|f| f.id == "cors").unwrap().status,
        Status::Review
    );
}

#[test]
fn oversized_values_fail_closed_and_resources_cover_all_rule_messages() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-large",
        HeaderValue::from_bytes(&vec![b'x'; 16_385]).unwrap(),
    );
    assert_eq!(validate_headers(&headers), Err(AuditError::HeadersLimit));
    let en: serde_json::Value =
        serde_json::from_str(include_str!("../../../resources/en.json")).unwrap();
    let pl: serde_json::Value =
        serde_json::from_str(include_str!("../../../resources/pl.json")).unwrap();
    assert_eq!(
        en.as_object().unwrap().keys().collect::<Vec<_>>(),
        pl.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    for part in [
        include_str!("../src/rules.rs"),
        include_str!("../src/rules/content_type.rs"),
        include_str!("../src/rules/cors.rs"),
        include_str!("../src/rules/csp.rs"),
        include_str!("../src/rules/framing.rs"),
        include_str!("../src/rules/referrer.rs"),
    ]
    .into_iter()
    .flat_map(|source| source.split('"'))
    .filter(|s| s.starts_with("detail.") || s.starts_with("check."))
    {
        assert!(
            en.get(part).and_then(|v| v.as_str()).is_some(),
            "missing resource: {part}"
        );
    }
}
