use header_audit::{AuditError, Status, audit, evaluate, parse_target, validate_headers};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

fn request(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    for _ in 0..8192 {
        let mut b = [0];
        assert_eq!(stream.read(&mut b).unwrap(), 1);
        bytes.push(b[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            return bytes;
        }
    }
    panic!("fixture request exceeded its limit");
}

#[test]
fn local_http_audit_reads_at_most_the_page_limit_and_exports_no_secrets() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/private-path?token=private-canary",
        server.local_addr().unwrap()
    );
    let worker = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        request(&mut stream);
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1000000000\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: private-cookie=private-canary\r\n\r\n<html><head><meta name=\"secret\" content=\"private-canary\"></head><body>";
        let _ = stream.write_all(head.as_bytes());
        // Twice the page limit and far less than announced: the audit must stop
        // at its limit instead of waiting for the rest.
        let filler = vec![b'x'; 64 * 1024];
        for _ in 0..64 {
            if stream.write_all(&filler).is_err() {
                return;
            }
        }
        let mut byte = [0];
        let _ = stream.read(&mut byte);
    });
    let report = audit(&url).unwrap();
    worker.join().unwrap();
    let page = report.settings.page.as_ref().unwrap();
    assert_eq!(page.end, header_audit::page::PageEnd::Limit);
    assert_eq!(page.bytes, header_audit::page::MAX_PAGE_BYTES as u64);
    assert_eq!(report.findings.len(), header_audit::check_ids().len());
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
    for secret in ["private-canary", "private-path", "Set-Cookie", "token="] {
        assert!(!json.contains(secret));
    }
    // The cookies check keeps the name and never the value.
    assert!(json.contains("\"name\":\"private-cookie\""));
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
    let transport = report.findings.iter().find(|f| f.id == "https").unwrap();
    assert_eq!(transport.status, Status::Warning);
    assert_eq!(transport.detail_key, "detail.cleartext");
    assert!(
        report
            .findings
            .iter()
            // The redirect check reads a request of its own, not this response.
            .filter(|f| {
                !matches!(
                    f.id,
                    "https"
                        | "cookies"
                        | "disclosure"
                        | "cache"
                        | "redirect"
                        | "securitytxt"
                        | "caa"
                        | "dnssec"
                        | "ipv6"
                        | "spf"
                        | "dmarc"
                        | "mtasts"
                        | "preloadlist"
                        | "exposedfiles"
                )
            })
            .all(|f| f.status == Status::Review)
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

// Serve scripted redirects and then a final 200. Record every actual GET,
// including any unexpected extra request after the last redirect.
fn audit_chain(
    start: &str,
    locations: &[&str],
) -> (Result<header_audit::Report, AuditError>, Vec<String>) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let url = format!("http://{}{start}", server.local_addr().unwrap());
    let worker = thread::spawn(move || audit(&url));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut paths = Vec::new();
    while !worker.is_finished() {
        assert!(Instant::now() < deadline, "local redirect audit timed out");
        match server.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                let bytes = request(&mut stream);
                let line = std::str::from_utf8(&bytes).unwrap().lines().next().unwrap();
                let path = line
                    .strip_prefix("GET ")
                    .unwrap()
                    .strip_suffix(" HTTP/1.1")
                    .unwrap();
                if let Some(location) = locations.get(paths.len()) {
                    write!(
                        stream,
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
                    )
                    .unwrap();
                } else {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n").unwrap();
                }
                paths.push(path.to_owned());
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(3))
            }
            Err(e) => panic!("fixture accept failed: {e}"),
        }
    }
    (worker.join().unwrap(), paths)
}

#[test]
fn redirect_to_a_requested_target_stops_before_another_get() {
    for location in ["", "#private-fragment", "/a/../start?token=canary#other"] {
        let (result, paths) = audit_chain("/start?token=canary#opening", &[location]);
        assert_eq!(paths, ["/start?token=canary"]);
        assert_eq!(result.unwrap_err().key(), "error.redirectLoop");
    }
    let (result, paths) = audit_chain("/start", &["/login", "/account", "./login#other"]);
    assert_eq!(paths, ["/start", "/login", "/account"]);
    assert_eq!(result.unwrap_err().key(), "error.redirectLoop");
}

#[test]
fn distinct_query_strings_can_reach_the_final_response_on_the_fifth_redirect() {
    let locations = ["?a=1&b=2", "?b=2&a=1", "?a=2", "/next", "/final"];
    let (report, paths) = audit_chain("/page", &locations);
    assert_eq!(
        paths,
        [
            "/page",
            "/page?a=1&b=2",
            "/page?b=2&a=1",
            "/page?a=2",
            "/next",
            "/final"
        ]
    );
    let report = report.unwrap();
    assert_eq!(report.redirects_followed, 5);
    assert_eq!(report.http_status, 200);
    assert!(!report.redirect_stopped);
}

#[test]
fn the_redirect_budget_and_repeated_targets_have_distinct_errors() {
    let (result, paths) = audit_chain("/0", &["/1", "/2", "/3", "/4", "/5", "/6"]);
    assert_eq!(paths, ["/0", "/1", "/2", "/3", "/4", "/5"]);
    assert_eq!(result.unwrap_err(), AuditError::RedirectLimit);
    let (result, paths) = audit_chain("/0", &["/1", "/2", "/3", "/4", "/5", "/3"]);
    assert_eq!(paths.len(), 6);
    assert_eq!(result.unwrap_err().key(), "error.redirectLoop");
}

#[test]
fn invalid_redirect_locations_do_not_make_another_request() {
    let long_path = format!("/{}", "a".repeat(4096));
    for location in [
        "example.test:443",
        "/a\tb",
        "https://user:secret@example.test/",
        "/one\r\nLocation: /two",
        &long_path,
    ] {
        let (result, paths) = audit_chain("/start", &[location]);
        assert_eq!(paths, ["/start"]);
        assert_eq!(result.unwrap_err(), AuditError::RedirectInvalid);
    }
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
        serde_json::from_str(include_str!("../../../../resources/en.json")).unwrap();
    let pl: serde_json::Value =
        serde_json::from_str(include_str!("../../../../resources/pl.json")).unwrap();
    assert_eq!(
        en.as_object().unwrap().keys().collect::<Vec<_>>(),
        pl.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    for part in [
        include_str!("../../src/rules.rs"),
        include_str!("../../src/rules/content_type.rs"),
        include_str!("../../src/rules/cors.rs"),
        include_str!("../../src/rules/csp.rs"),
        include_str!("../../src/rules/framing.rs"),
        include_str!("../../src/rules/referrer.rs"),
        include_str!("../../src/rules/renewal.rs"),
        include_str!("../../src/rules/redirect.rs"),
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

/// Keys that are written twice in a text file, in order of appearance. A JSON
/// reader keeps the last value of a repeated key, so a new text with an existing
/// name would replace the old one without any other test noticing.
fn repeated_keys(text: &str) -> Vec<&str> {
    let mut seen = std::collections::BTreeSet::new();
    text.lines()
        .filter_map(|line| line.strip_prefix("  \"")?.split_once("\":"))
        .map(|(key, _)| key)
        .filter(|key| !seen.insert(*key))
        .collect()
}

#[test]
fn every_text_key_is_written_once() {
    // Canary: a planted repeat must be found.
    assert_eq!(
        repeated_keys("{\n  \"a\": \"1\",\n  \"b\": \"2\",\n  \"a\": \"3\"\n}"),
        ["a"]
    );
    for (name, text) in [
        ("en.json", include_str!("../../../../resources/en.json")),
        ("pl.json", include_str!("../../../../resources/pl.json")),
    ] {
        assert_eq!(repeated_keys(text), Vec::<&str>::new(), "{name}");
    }
}
