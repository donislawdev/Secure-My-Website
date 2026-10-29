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
    net::TcpListener,
    sync::Arc,
    thread,
};

const TOKEN: &str = "fixture-only.bearer-canary.signature";

fn observe(
    status: u16,
    locations: &[&str],
    trust_fixture: bool,
) -> (Result<Report, AuditError>, String) {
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
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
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
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), socket);
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ if !trust_fixture => return (listener, request),
                other => panic!("fixture HTTP read failed: {other:?}"),
            }
            assert!(request.len() <= 32_768);
        }
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        (listener, request)
    });
    let mut builder = client_builder();
    if trust_fixture {
        builder = builder
            .add_root_certificate(reqwest::Certificate::from_pem(ca.pem().as_bytes()).unwrap());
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
    (result, String::from_utf8(request).unwrap())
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
        assert_eq!(report.schema_version, 2);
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
