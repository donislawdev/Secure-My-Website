//! Loopback TLS exercises the actual collector without changing system trust.

use super::*;
use crate::{
    export::{ReportFormat, render_report},
    text::Language,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
};

const TOKEN: &str = "fixture-only.bearer-canary.signature";

#[test]
fn https_audit_reports_http2_selected_by_alpn() {
    let (mut tls, root) = tls_fixture("h2.test");
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(6), async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                    .accept(stream)
                    .await
                    .unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let mut server = h2::server::handshake(tls).await.unwrap();
                let (request, mut reply) = server.accept().await.unwrap().unwrap();
                assert_eq!(request.method(), http::Method::GET);
                assert!(request.headers().get("connection").is_none());
                reply
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        true,
                    )
                    .unwrap();
                // Drive the response until the one-request client disconnects.
                let _ = server.accept().await;
            })
            .await
            .unwrap();
        });
    });
    let client = client_builder()
        .resolve("h2.test", addr)
        .add_root_certificate(root)
        .build()
        .unwrap();
    let report = collect(
        Url::parse("https://h2.test/").unwrap(),
        None,
        client,
        Instant::now(),
    )
    .unwrap()
    .report;
    server.join().unwrap();
    assert_eq!(
        report.http_version,
        Some(crate::protocol::HttpVersion::Http2)
    );
    assert_eq!(
        report.http3_probe,
        Some(crate::protocol::Http3Probe::NotTested)
    );
    let json = render_report(&report, ReportFormat::Json, Language::En).unwrap();
    assert_eq!(
        crate::import::parse_report(&json).unwrap().http_version,
        report.http_version
    );
}

fn tls_fixture(host: &str) -> (ServerConfig, reqwest::Certificate) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Ephemeral audit test CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![host.into()]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "Ephemeral audit test server");
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let leaf = params.signed_by(&key, &issuer).unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
    let root = reqwest::Certificate::from_pem(ca.pem().as_bytes()).unwrap();
    (config, root)
}

fn accept(listener: &TcpListener) -> TcpStream {
    let until = Instant::now() + Duration::from_secs(10);
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("fixture did not accept a connection: {e}"),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
}

fn read_head(stream: &mut impl Read, head: &mut Vec<u8>) -> std::io::Result<()> {
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32_768);
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    Ok(())
}

fn observe(
    status: u16,
    locations: &[&str],
    trust_fixture: bool,
) -> (Result<Report, AuditError>, String) {
    let (config, root) = tls_fixture("127.0.0.1");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let mut response = format!(
        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\nSet-Cookie: echoed={TOKEN}\r\nX-Reflected-Token: {TOKEN}\r\n"
    );
    for location in locations {
        response.push_str(&format!(
            "Location: {}\r\n",
            location.replace("{origin}", &origin)
        ));
    }
    response.push_str("\r\n");
    let worker = thread::spawn(move || {
        let socket = accept(&listener);
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), socket);
        let mut request = Vec::new();
        if let Err(error) = read_head(&mut stream, &mut request) {
            assert!(!trust_fixture, "fixture HTTP read failed: {error}");
            return (listener, request);
        }
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        (listener, request)
    });
    let mut builder = client_builder();
    if trust_fixture {
        builder = builder.add_root_certificate(root);
    }
    let token = BearerToken::new(TOKEN.into()).unwrap();
    assert!(token.header().is_sensitive());
    assert!(!format!("{:?}", token.header()).contains(TOKEN));
    let result = collect(
        parse_target(&format!("{origin}/private-path?private-query=value")).unwrap(),
        Some(token),
        builder.build().unwrap(),
        Instant::now(),
    );
    let (listener, request) = worker.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "unexpected second connection"
    );
    (
        result.map(|audit| audit.report),
        String::from_utf8(request).unwrap(),
    )
}

#[test]
fn bearer_reaches_only_the_requested_tls_endpoint_and_never_the_report() {
    for status in [200, 401, 403] {
        let (report, request) = observe(status, &[], true);
        assert!(request.starts_with("GET /private-path?private-query=value HTTP/1.1\r\n"));
        let headers: Vec<_> = request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .collect();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].1.trim(), format!("Bearer {TOKEN}"));
        let report = report.unwrap();
        assert_eq!(report.schema_version, 3);
        assert_eq!(report.authentication, RequestAuthentication::Bearer);
        assert_eq!(report.http_status, status);
        assert_eq!(report.redirects_followed, 0);
        assert!(!report.redirect_stopped);
        assert_eq!(report.findings.len(), 8);
        let key = match status {
            401 => "auth.unauthorized",
            403 => "auth.forbidden",
            _ => "auth.bearerContext",
        };
        assert_eq!(report.authentication.context_key(status), key);
        for format in [ReportFormat::Json, ReportFormat::Markdown] {
            for language in [Language::En, Language::Pl] {
                let output =
                    String::from_utf8(render_report(&report, format, language).unwrap()).unwrap();
                for secret in [
                    TOKEN,
                    "private-path",
                    "private-query",
                    "Set-Cookie",
                    "X-Reflected-Token",
                ] {
                    assert!(
                        !output.contains(secret),
                        "report exposed private response/request data"
                    );
                }
            }
        }
    }
}

#[test]
fn bearer_stops_every_redirect_including_same_origin_and_invalid_locations() {
    for (status, locations) in [
        (301, vec!["/same-origin"]),
        (302, vec!["{origin}/same-origin"]),
        (303, vec!["https://outside.invalid/"]),
        (307, vec!["http://127.0.0.1:1/downgrade"]),
        (308, vec!["https://127.0.0.1:1/different-port"]),
        (302, vec![]),
        (302, vec!["/one", "/two"]),
        (302, vec!["https://[invalid"]),
    ] {
        let (report, _) = observe(status, &locations, true);
        let report = report.unwrap();
        assert_eq!(report.http_status, status);
        assert!(report.redirect_stopped);
        assert_eq!(report.redirects_followed, 0);
        let markdown = String::from_utf8(
            render_report(&report, ReportFormat::Markdown, Language::En).unwrap(),
        )
        .unwrap();
        assert!(markdown.contains("Bearer requests never follow redirects"));
    }
}

#[test]
fn bearer_is_not_sent_when_the_tls_certificate_is_untrusted() {
    let (report, request) = observe(200, &[], false);
    assert_eq!(report.unwrap_err(), AuditError::Connection);
    assert!(
        request.is_empty(),
        "HTTP credentials were sent before TLS trust was established"
    );
}

#[test]
fn transport_remembers_http_entry_after_verified_tls_redirects() {
    const HOST: &str = "upgrade.test";
    let (config, root) = tls_fixture(HOST);
    let config = Arc::new(config);
    for (entry_scheme, stopped) in [("http", false), ("https", false), ("http", true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = client_builder()
            .resolve(HOST, listener.local_addr().unwrap())
            .add_root_certificate(root.clone())
            .build()
            .unwrap();
        let config = Arc::clone(&config);
        let worker = thread::spawn(move || {
            // Both default-port origins resolve to this one ephemeral listener.
            let last_response = if stopped {
                "301 Moved Permanently\r\nLocation: http://upgrade.test/out"
            } else {
                "200 OK\r\nStrict-Transport-Security: max-age=3600\r\nX-Content-Type-Options: nosniff\r\nContent-Type: application/json"
            };
            for (path, response) in [
                (
                    "/entry",
                    "302 Found\r\nLocation: https://upgrade.test/middle",
                ),
                ("/middle", "307 Temporary Redirect\r\nLocation: /last"),
                ("/last", last_response),
            ] {
                let mut socket = accept(&listener);
                if path == "/entry" && entry_scheme == "http" {
                    reply(&mut socket, path, response);
                } else {
                    let tls = ServerConnection::new(Arc::clone(&config)).unwrap();
                    reply(&mut StreamOwned::new(tls, socket), path, response);
                }
            }
        });
        let entry = parse_target(&format!("{entry_scheme}://{HOST}/entry")).unwrap();
        let result = collect(entry, None, client, Instant::now());
        worker.join().unwrap();
        let audit = result.unwrap();
        assert_eq!(audit.settings.hsts.is_some(), !stopped);
        let desktop = serde_json::to_value(&audit).unwrap();
        assert_eq!(desktop["report"]["schemaVersion"], 3);
        if stopped {
            assert!(desktop["settings"]["hsts"].is_null());
        } else {
            assert_eq!(desktop["settings"]["hsts"]["maxAgeSeconds"], "3600");
            assert_eq!(desktop["settings"]["hsts"]["includeSubdomains"], false);
        }
        let report = audit.report;
        assert_eq!(report.origin, "https://upgrade.test");
        assert_eq!(report.redirects_followed, 2);
        assert_eq!(report.redirect_stopped, stopped);
        let finding = |id| report.findings.iter().find(|f| f.id == id).unwrap();
        let transport = finding("https");
        let expected = if entry_scheme == "http" {
            (Status::Warning, "detail.httpsAfterHttp")
        } else {
            (Status::Pass, "detail.https")
        };
        assert_eq!((transport.status, transport.detail_key), expected);
        if entry_scheme == "http" {
            assert_eq!(transport.guidance_key, "guidance.httpsAfterHttp");
        }
        if stopped {
            assert!(
                report
                    .findings
                    .iter()
                    .filter(|f| f.id != "https")
                    .all(|f| f.detail_key == "detail.redirectStopped")
            );
        } else {
            assert_eq!(finding("hsts").status, Status::Pass);
            assert_eq!(
                report
                    .findings
                    .iter()
                    .filter(|f| f.status == Status::Warning)
                    .count(),
                usize::from(entry_scheme == "http")
            );
        }
        let bytes = render_report(&report, ReportFormat::Json, Language::En).unwrap();
        let json = std::str::from_utf8(&bytes).unwrap();
        for private_path in ["/entry", "/middle", "/last", "/out"] {
            assert!(!json.contains(private_path));
        }
        let saved = crate::import::parse_report(&bytes).unwrap();
        let viewed = saved.findings.iter().find(|f| f.id == "https").unwrap();
        assert_eq!((viewed.status, viewed.detail_key), expected);
    }
}

fn reply(stream: &mut (impl Read + Write), path: &str, response: &str) {
    let mut request = Vec::new();
    read_head(stream, &mut request).unwrap();
    assert!(request.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
    write!(
        stream,
        "HTTP/1.1 {response}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    stream.flush().unwrap();
}
