//! Loopback TLS exercises the actual collector without changing system trust.

use super::*;
use crate::{export::ReportFormat, test_support::render_report, text::Language};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

const TOKEN: &str = "fixture-only.bearer-canary.signature";

#[test]
fn https_audit_reports_http2_selected_by_alpn() {
    let (mut tls, root) = tls_fixture_with("h2.test", &rustls::version::TLS12, |_| {});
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
    let client = fixture_client(Some(root))
        .resolve("h2.test", addr)
        .build()
        .unwrap();
    let report = collect(
        Url::parse("https://h2.test/").unwrap(),
        None,
        client,
        Instant::now(),
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(
        report.http_version,
        Some(crate::protocol::HttpVersion::Http2)
    );
    assert_eq!(report.http3_probe, crate::protocol::Http3Probe::NotTested);
    let json = render_report(&report, ReportFormat::Json, Language::En).unwrap();
    let imported = crate::test_support::parse_report(&json).unwrap();
    assert!(
        imported
            .settings
            .rows("https", Language::En)
            .contains(&("fact.https.tls", "TLS 1.2".into()))
    );
    assert_eq!(imported.http_version, report.http_version);
}

/// The connections a client opened for three requests, over HTTP/2 or HTTP/1.1 without
/// TLS, to a server that never says it will close one.
fn connections_of(client: reqwest::blocking::ClientBuilder, http2: bool) -> usize {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/", listener.local_addr().unwrap());
    let opened = Arc::new(AtomicUsize::new(0));
    let count = opened.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            count.fetch_add(1, Ordering::SeqCst);
            let stream = stream.unwrap();
            thread::spawn(move || {
                if http2 {
                    serve_http2(stream)
                } else {
                    serve_http1(stream)
                }
            });
        }
    });
    let client = if http2 {
        client.http2_prior_knowledge()
    } else {
        client
    };
    let client = client.build().unwrap();
    for _ in 0..3 {
        let answer = client.get(&address).send().unwrap();
        assert_eq!(answer.text().unwrap(), "body");
    }
    opened.load(Ordering::SeqCst)
}

fn serve_http1(mut stream: TcpStream) {
    let mut request = Vec::new();
    let mut byte = [0];
    while matches!(stream.read(&mut byte), Ok(1)) {
        request.push(byte[0]);
        if request.ends_with(b"\r\n\r\n") {
            request.clear();
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
            stream.write_all(answer).unwrap();
        }
    }
}

fn serve_http2(stream: TcpStream) {
    stream.set_nonblocking(true).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stream = tokio::net::TcpStream::from_std(stream).unwrap();
        let mut server = h2::server::handshake(stream).await.unwrap();
        while let Some(Ok((request, mut reply))) = server.accept().await {
            // The header that ends a connection of HTTP/1.1 is an error in HTTP/2.
            assert!(request.headers().get("connection").is_none());
            let answer = http::Response::new(());
            let mut body = reply.send_response(answer, false).unwrap();
            body.send_data("body".into(), true).unwrap();
        }
    });
}

#[test]
fn many_requests_share_a_connection_only_over_http2() {
    let one_each = || client_builder(tls::config().unwrap());
    let many = || client_for_many(tls::config().unwrap());
    assert_eq!(connections_of(many(), true), 1);
    assert_eq!(connections_of(many(), false), 3);
    // The servers can see the difference: a client that shares nothing opens three.
    assert_eq!(connections_of(one_each(), true), 3);
}

fn fixture_client(root: Option<CertificateDer<'static>>) -> reqwest::blocking::ClientBuilder {
    let tls = match root {
        Some(root) => tls::config_with_verifier(
            |provider| rustls_platform_verifier::Verifier::new_with_extra_roots([root], provider),
            &tls::IncompleteChains::default(),
        ),
        None => tls::config(),
    };
    client_builder(tls.unwrap())
}

fn tls_fixture(host: &str) -> (ServerConfig, CertificateDer<'static>) {
    tls_fixture_with(host, &rustls::version::TLS13, |_| {})
}

fn tls_fixture_with(
    host: &str,
    version: &'static SupportedProtocolVersion,
    configure: impl FnOnce(&mut CertificateParams),
) -> (ServerConfig, CertificateDer<'static>) {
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
    configure(&mut params);
    let leaf = params.signed_by(&key, &issuer).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(tls::crypto_provider()))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone(), ca.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    (config, ca.der().clone())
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
    observe_with_certificate(status, locations, tls_fixture("127.0.0.1"), trust_fixture)
}

fn observe_with_certificate(
    status: u16,
    locations: &[&str],
    (config, root): (ServerConfig, CertificateDer<'static>),
    trust_fixture: bool,
) -> (Result<Report, AuditError>, String) {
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
        if read_head(&mut stream, &mut request).is_err() {
            return (listener, request);
        }
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        (listener, request)
    });
    let builder = fixture_client(trust_fixture.then_some(root));
    let token = BearerToken::new(TOKEN.into()).unwrap();
    assert!(token.header().is_sensitive());
    assert!(!format!("{:?}", token.header()).contains(TOKEN));
    let result = collect(
        parse_target(&format!("{origin}/private-path?private-query=value")).unwrap(),
        Some(&token),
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
        assert_eq!(report.http_version, Some(protocol::HttpVersion::Http11));
        assert!(
            report
                .settings
                .rows("https", Language::En)
                .contains(&("fact.https.tls", "TLS 1.3".into()))
        );
        assert_eq!(report.authentication, RequestAuthentication::Bearer);
        assert_eq!(report.http_status, status);
        assert_eq!(report.redirects_followed, 0);
        assert!(!report.redirect_stopped);
        assert_eq!(report.findings.len(), crate::check_ids().len());
        let key = match status {
            401 => "auth.unauthorized",
            403 => "auth.forbidden",
            _ => "auth.bearerContext",
        };
        assert_eq!(report.authentication.context_key(status), key);
        // The token marks the response as one user's data for the cache check.
        let cache = report.findings.iter().find(|f| f.id == "cache").unwrap();
        let expected = match status {
            200 => (Status::Review, "detail.cacheBrowser"),
            _ => (Status::NotApplicable, "detail.cacheRefused"),
        };
        assert_eq!((cache.status, cache.detail_key), expected);
        for format in [ReportFormat::Json, ReportFormat::Markdown] {
            for language in [Language::En, Language::Pl] {
                let output =
                    String::from_utf8(render_report(&report, format, language).unwrap()).unwrap();
                // The cookies check shows a cookie's name and never its value.
                assert!(output.contains("echoed"));
                for secret in [TOKEN, "private-path", "private-query", "X-Reflected-Token"] {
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
    let repeated = format!("https://outside.invalid/{TOKEN}/start");
    let encoded = repeated.replace('~', "%7E").replace('/', "%2f");
    let encoded = encoded.replacen(
        "https:%2f%2foutside.invalid%2f",
        "https://outside.invalid/",
        1,
    );
    for (status, locations, shown) in [
        (301, vec!["/same-origin"], Some("/same-origin")),
        (
            302,
            vec!["{origin}/same-origin?private"],
            Some("/same-origin"),
        ),
        (
            303,
            vec!["https://outside.invalid/"],
            Some("https://outside.invalid/"),
        ),
        (
            307,
            vec!["http://127.0.0.1:1/downgrade"],
            Some("http://127.0.0.1:1/downgrade"),
        ),
        (
            308,
            vec!["https://127.0.0.1:1/different-port"],
            Some("https://127.0.0.1:1/different-port"),
        ),
        (302, vec![], None),
        (302, vec!["/one", "/two"], None),
        (302, vec!["https://[invalid"], None),
        // The token never gets into a report by a way the site chooses.
        (302, vec![&*repeated], None),
        (302, vec![&*encoded], None),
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
        let shown = shown.map(|address| match address.strip_prefix('/') {
            Some(path) => format!("{}/{path}", report.origin),
            None => address.to_owned(),
        });
        assert_eq!(report.settings.redirect_to, shown, "{locations:?}");
        let notice = if shown.is_some() {
            "a request with a token never follows a redirect"
        } else {
            "it does not give an address"
        };
        assert!(markdown.contains(notice));
    }
}

#[test]
fn bearer_is_not_sent_when_the_tls_certificate_is_untrusted() {
    let (report, request) = observe(200, &[], false);
    let rejection = report.unwrap_err();
    // Apple can report a general rejection for a chain ending in an explicitly
    // supplied, untrusted root. Its localized explanation is not a stable API.
    #[cfg(target_os = "macos")]
    assert!(matches!(
        rejection,
        AuditError::Tls(TlsFailure::CertificateRejected | TlsFailure::UnknownIssuer)
    ));
    #[cfg(not(target_os = "macos"))]
    assert_eq!(rejection, AuditError::Tls(TlsFailure::UnknownIssuer));
    assert!(
        request.is_empty(),
        "HTTP credentials were sent before TLS trust was established"
    );
}

#[test]
fn rejected_certificates_explain_the_problem_before_sending_any_http() {
    let expired = tls_fixture_with("127.0.0.1", &rustls::version::TLS13, |p| {
        p.not_after = rcgen::date_time_ymd(2001, 1, 1);
    });
    let future = tls_fixture_with("127.0.0.1", &rustls::version::TLS13, |p| {
        p.not_before = rcgen::date_time_ymd(4095, 1, 1);
    });
    for (fixture, expected) in [
        (expired, TlsFailure::Expired),
        (future, TlsFailure::NotYetValid),
        (tls_fixture("wrong-name.test"), TlsFailure::Hostname),
    ] {
        let (result, request) = observe_with_certificate(200, &[], fixture, true);
        assert!(request.is_empty());
        assert_eq!(result.unwrap_err(), AuditError::Tls(expected));
    }
}

#[test]
fn certificate_dates_reach_the_https_result_of_a_real_audit() {
    let now = time::OffsetDateTime::now_utc();
    // A 150-day head start keeps the fixed caps (30 and 7 days) in charge.
    for (days_left, expected) in [
        (3, (Status::Warning, "detail.certificateEndsSoon")),
        (20, (Status::Review, "detail.certificateRenewalDue")),
        (60, (Status::Pass, "detail.https")),
    ] {
        let fixture = tls_fixture_with("127.0.0.1", &rustls::version::TLS13, |p| {
            p.not_before = now - time::Duration::days(150);
            p.not_after = now + time::Duration::days(days_left);
        });
        let (result, _) = observe_with_certificate(200, &[], fixture, true);
        let report = result.unwrap();
        let transport = report.findings.iter().find(|f| f.id == "https").unwrap();
        assert_eq!(
            (transport.status, transport.detail_key),
            expected,
            "{days_left} days left"
        );
    }
}

/// Answers /entry with a redirect to https, /middle with one to /last, and /last with
/// a page, or with a redirect back to http:// when `stopped`. /entry comes over plain
/// HTTP when `http_entry`, everything else over TLS.
fn serve_upgrade(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    http_entry: bool,
    stopped: bool,
) -> thread::JoinHandle<()> {
    // Both default-port origins resolve to this one ephemeral listener.
    let last_response = if stopped {
        "301 Moved Permanently\r\nLocation: http://upgrade.test/out"
    } else {
        "200 OK\r\nStrict-Transport-Security: max-age=31536000\r\nX-Content-Type-Options: nosniff\r\nContent-Type: application/json"
    };
    thread::spawn(move || {
        for (path, response) in [
            (
                "/entry",
                "302 Found\r\nLocation: https://upgrade.test/middle",
            ),
            ("/middle", "307 Temporary Redirect\r\nLocation: /last"),
            ("/last", last_response),
        ] {
            let mut socket = accept(&listener);
            if path == "/entry" && http_entry {
                reply(&mut socket, path, response);
            } else {
                let tls = ServerConnection::new(Arc::clone(&config)).unwrap();
                reply(&mut StreamOwned::new(tls, socket), path, response);
            }
        }
    })
}

/// The saved report names the certificate and its own HTTPS result, and no path the
/// redirects went through. Only the address the audit did not go to is there.
fn assert_saved_without_paths(report: &Report, https: (Status, &str)) {
    let bytes = render_report(report, ReportFormat::Json, Language::En).unwrap();
    let json = std::str::from_utf8(&bytes).unwrap();
    assert!(json.contains("Ephemeral audit test CA"));
    for private_path in ["/entry", "/middle", "/last"] {
        assert!(!json.contains(private_path));
    }
    let to = report.redirect_stopped.then_some("http://upgrade.test/out");
    assert_eq!(report.settings.redirect_to.as_deref(), to);
    assert_eq!(json.contains("/out"), report.redirect_stopped);
    let saved = crate::test_support::parse_report(&bytes).unwrap();
    let viewed = saved.findings.iter().find(|f| f.id == "https").unwrap();
    assert_eq!((viewed.status, viewed.detail_key), https);
}

#[test]
fn transport_remembers_http_entry_after_verified_tls_redirects() {
    const HOST: &str = "upgrade.test";
    let (config, root) = tls_fixture(HOST);
    let config = Arc::new(config);
    for (entry_scheme, stopped) in [("http", false), ("https", false), ("http", true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = fixture_client(Some(root.clone()))
            .resolve(HOST, listener.local_addr().unwrap())
            .build()
            .unwrap();
        let worker = serve_upgrade(
            listener,
            Arc::clone(&config),
            entry_scheme == "http",
            stopped,
        );
        let entry = parse_target(&format!("{entry_scheme}://{HOST}/entry")).unwrap();
        let result = collect(entry, None, client, Instant::now());
        worker.join().unwrap();
        let report = result.unwrap();
        let settings = &report.settings;
        assert_eq!(settings.hsts.is_some(), !stopped);
        let cert = settings.certificate.as_ref().expect("TLS peer metadata");
        assert_eq!(
            cert.issuer_common_name.as_deref(),
            Some("Ephemeral audit test CA")
        );
        assert_eq!(cert.issued_utc, "1975-01-01T00:00:00Z");
        assert_eq!(cert.expires_utc, "4096-01-01T00:00:00Z");
        assert_eq!(cert.san_counts.as_ref().unwrap().dns, 1);
        assert_eq!(cert.san_counts.as_ref().unwrap().ip, 0);
        let desktop = serde_json::to_value(&report).unwrap();
        if stopped {
            assert!(desktop["settings"]["hsts"].is_null());
        } else {
            assert_eq!(desktop["settings"]["hsts"]["maxAgeSeconds"], "31536000");
            assert_eq!(desktop["settings"]["hsts"]["includeSubdomains"], false);
        }
        assert_eq!(report.origin, "https://upgrade.test");
        assert_eq!(report.redirects_followed, 2);
        assert_eq!(report.redirect_stopped, stopped);
        let finding = |id| report.findings.iter().find(|f| f.id == id).unwrap();
        let transport = finding("https");
        let expected = if entry_scheme == "http" {
            (Status::Pass, "detail.httpsAfterHttp")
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
                    // The redirect check and the request for exposed files read requests
                    // of their own, not this response.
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
                    .all(|f| f.detail_key == "detail.redirectStopped")
            );
        } else {
            assert_eq!(finding("hsts").status, Status::Pass);
            // A redirect to HTTPS is not a warning, HSTS judges the first request.
            assert!(report.findings.iter().all(|f| f.status != Status::Warning));
        }
        assert_saved_without_paths(&report, expected);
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
