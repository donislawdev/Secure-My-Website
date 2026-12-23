use super::{
    CorsAnswer, CorsProbe, CorsResult, CorsTest, LOOK_ALIKE_SUFFIX, OTHER_SITE, ask_all,
    preflight::{ChangeMethod, PreflightResult, judge},
    read, tests,
};
use reqwest::{Url, header::HeaderMap};
use std::io::{Read, Write};

fn headers(fields: &[(&'static str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        map.append(*name, value.parse().unwrap());
    }
    map
}

const SENT: &str = "https://secure-my-website.invalid";

#[test]
fn answers_follow_the_cors_check_of_fetch() {
    let allowed = |credentials, vary_origin| CorsResult::Allowed {
        credentials,
        vary_origin,
    };
    for (fields, expected) in [
        (vec![], CorsResult::NotAllowed {}),
        (
            vec![("access-control-allow-origin", "*")],
            CorsResult::AnySite {},
        ),
        // A browser refuses * with cookies, but still lets any site read without them.
        (
            vec![
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "true"),
            ],
            CorsResult::AnySite {},
        ),
        (
            vec![("access-control-allow-origin", SENT)],
            allowed(false, false),
        ),
        (
            vec![(
                "access-control-allow-origin",
                " https://secure-my-website.invalid\t",
            )],
            allowed(false, false),
        ),
        (
            vec![
                ("access-control-allow-origin", SENT),
                ("access-control-allow-credentials", "true"),
                ("vary", "Accept-Encoding, origin"),
            ],
            allowed(true, true),
        ),
        (
            vec![
                ("access-control-allow-origin", SENT),
                ("access-control-allow-credentials", "TRUE"),
                ("vary", "*"),
            ],
            allowed(false, true),
        ),
        // Repeated fields are combined by the browser and no longer match.
        (
            vec![
                ("access-control-allow-origin", SENT),
                ("access-control-allow-origin", SENT),
            ],
            CorsResult::NotAllowed {},
        ),
        (
            vec![
                ("access-control-allow-origin", SENT),
                ("access-control-allow-credentials", "true"),
                ("access-control-allow-credentials", "true"),
            ],
            allowed(false, false),
        ),
        (
            vec![(
                "access-control-allow-origin",
                "https://SECURE-my-website.invalid",
            )],
            CorsResult::NotAllowed {},
        ),
        (
            vec![(
                "access-control-allow-origin",
                "https://secure-my-website.invalid/",
            )],
            CorsResult::NotAllowed {},
        ),
        (
            vec![("access-control-allow-origin", "https://shop.test")],
            CorsResult::NotAllowed {},
        ),
    ] {
        assert_eq!(read(&headers(&fields), SENT), expected, "{fields:?}");
    }
}

#[test]
fn each_address_gets_the_origins_it_can_be_tested_with() {
    let origins =
        |address: &str| -> Vec<(CorsTest, String)> { tests(&Url::parse(address).unwrap()) };
    assert_eq!(
        origins("https://shop.test/cart?id=1"),
        [
            (CorsTest::OtherSite, OTHER_SITE.to_owned()),
            (CorsTest::Null, "null".to_owned()),
            (
                CorsTest::Prefix,
                format!("https://shop.test{LOOK_ALIKE_SUFFIX}")
            ),
            (CorsTest::Http, "http://shop.test".to_owned()),
        ]
    );
    assert_eq!(
        origins("https://shop.test:8443/").last().unwrap().1,
        "http://shop.test:8443"
    );
    let ipv6 = origins("https://[::1]/");
    assert!(ipv6.iter().all(|(test, _)| *test != CorsTest::Prefix));
    assert_eq!(ipv6.last().unwrap().1, "http://[::1]");
    // Already http://, so the http:// test would ask as the site itself.
    let plain = origins("http://127.0.0.1:8080/");
    assert_eq!(plain.len(), 3);
    assert_eq!(plain[2].1, format!("https://127.0.0.1{LOOK_ALIKE_SUFFIX}"));
    for address in [
        "https://shop.test/",
        "https://[::1]/",
        "http://127.0.0.1:1/",
    ] {
        for (test, origin) in origins(address) {
            let answer = CorsAnswer {
                test,
                origin,
                status: Some(200),
                result: CorsResult::NotAllowed {},
            };
            assert!(answer.valid(), "{answer:?}");
        }
    }
}

/// Answers each connection with what `answer` returns for its Origin header, and gives
/// back every request as it came.
fn server(answer: fn(&str) -> String) -> (Url, std::sync::mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = [0; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            let origin = request
                .lines()
                .find_map(|line| line.strip_prefix("origin: "))
                .unwrap_or_default()
                .to_owned();
            let _ = sent.send(request);
            let _ = stream.write_all(answer(&origin).as_bytes());
        }
    });
    (
        Url::parse(&format!("http://127.0.0.1:{port}/page?q=1")).unwrap(),
        received,
    )
}

/// The method and the Origin of each request the server got.
fn asked(requests: &std::sync::mpsc::Receiver<String>) -> Vec<String> {
    requests
        .try_iter()
        .map(|request| {
            let method = request.split(' ').next().unwrap_or_default();
            let origin = request.lines().find_map(|l| l.strip_prefix("origin: "));
            format!("{method} {}", origin.unwrap_or_default())
        })
        .collect()
}

fn client() -> reqwest::blocking::Client {
    crate::client_for_many(crate::tls::config().unwrap())
        .build()
        .unwrap()
}

fn response(extra: &str) -> String {
    format!("HTTP/1.1 200 OK\r\n{extra}Content-Length: 4\r\nConnection: close\r\n\r\nbody")
}

#[test]
fn a_server_that_copies_any_origin_gets_one_get() {
    let (address, requests_of) = server(|origin| {
        response(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
        ))
    });
    let probe = ask_all(&client(), &address).probe;
    assert_eq!(
        probe.answers,
        [CorsAnswer {
            test: CorsTest::OtherSite,
            origin: OTHER_SITE.into(),
            status: Some(200),
            result: CorsResult::Allowed {
                credentials: true,
                vary_origin: false
            },
        }]
    );
    assert!(probe.valid());
    let requests = [format!("GET {OTHER_SITE}"), format!("OPTIONS {OTHER_SITE}")];
    assert_eq!(asked(&requests_of), requests);
}

/// Only pages count, and each of them lists a nonce once however often its policy uses it.
#[test]
fn the_nonces_of_every_page_are_handed_over_beside_the_report() {
    let (address, _) = server(|origin| {
        if origin == "null" {
            "HTTP/1.1 404 Not Found\r\nContent-Security-Policy: script-src 'nonce-error'\r\nContent-Length: 0\r\n\r\n"
                .to_owned()
        } else {
            response(
                "Content-Security-Policy: script-src 'nonce-same'; script-src-elem 'nonce-same'\r\n",
            )
        }
    });
    let asked = ask_all(&client(), &address);
    assert_eq!(asked.nonces, ["'nonce-same'", "'nonce-same'"]);
    let saved = serde_json::to_string(&asked.probe).unwrap();
    assert!(!saved.contains("nonce"), "{saved}");
}

#[test]
fn a_server_that_allows_only_null_is_asked_every_test() {
    let (address, origins) = server(|origin| {
        if origin == "null" {
            response("Access-Control-Allow-Origin: null\r\nVary: Origin\r\n")
        } else {
            response("")
        }
    });
    let probe = ask_all(&client(), &address).probe;
    let results: Vec<_> = probe.answers.iter().map(|a| (a.test, &a.result)).collect();
    assert_eq!(
        results,
        [
            (CorsTest::OtherSite, &CorsResult::NotAllowed {}),
            (
                CorsTest::Null,
                &CorsResult::Allowed {
                    credentials: false,
                    vary_origin: true
                }
            ),
            (CorsTest::Prefix, &CorsResult::NotAllowed {}),
        ]
    );
    assert!(probe.valid());
    assert_eq!(origins.try_iter().count(), 4);
}

#[test]
fn a_rate_limit_stops_the_requests_and_proves_nothing() {
    let (address, origins) = server(|origin| {
        if origin == "null" {
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\n\r\n"
                .to_owned()
        } else {
            response("")
        }
    });
    let probe = ask_all(&client(), &address).probe;
    let results: Vec<_> = probe
        .answers
        .iter()
        .map(|a| (a.test, a.status, &a.result))
        .collect();
    assert_eq!(
        results,
        [
            (CorsTest::OtherSite, Some(200), &CorsResult::NotAllowed {}),
            (CorsTest::Null, Some(429), &CorsResult::RateLimited {}),
        ]
    );
    assert!(probe.valid());
    assert_eq!(origins.try_iter().count(), 2, "requests after the 429");
    let rows = probe.display_rows(crate::text::Language::En);
    assert_eq!(rows.last().unwrap().0, "corsProbe.rest");
    assert_eq!(probe.preflight, None);
    // A 429 that still names the origin lets it read the page.
    let (address, requests) = server(|origin| {
        format!(
            "HTTP/1.1 429 Too Many Requests\r\nAccess-Control-Allow-Origin: {origin}\r\nContent-Length: 0\r\n\r\n"
        )
    });
    let probe = ask_all(&client(), &address).probe;
    assert!(probe.answers[0].result.allows());
    assert!(probe.valid());
    assert_eq!(requests.try_iter().count(), 1, "requests after the 429");
}

#[test]
fn redirects_and_closed_connections_are_recorded_not_followed() {
    let (address, origins) = server(|_| {
        "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n".to_owned()
    });
    let probe = ask_all(&client(), &address).probe;
    assert_eq!(probe.answers.len(), 3);
    assert!(
        probe
            .answers
            .iter()
            .all(|a| a.result == CorsResult::Redirect {} && a.status == Some(302))
    );
    let preflight = probe.preflight.unwrap();
    assert_eq!(preflight.result, PreflightResult::Redirect {});
    assert_eq!(origins.try_iter().count(), 4, "the redirect was followed");
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = Url::parse(&format!("http://{}/", closed.local_addr().unwrap())).unwrap();
    drop(closed);
    let probe = ask_all(&client(), &address).probe;
    assert!(probe.answers.iter().all(|a| a.status.is_none()
        && matches!(&a.result, CorsResult::Failed { key } if key == "error.connection")));
    assert!(probe.valid());
}

#[test]
fn the_preflight_asks_as_a_browser_does_and_sends_nothing_else() {
    let (address, requests) = server(|origin| {
        response(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Headers: Content-Type\r\n"
        ))
    });
    let probe = ask_all(&client(), &address).probe;
    let sent = requests.try_iter().last().unwrap().to_ascii_lowercase();
    assert!(sent.starts_with("options /page?q=1 http/1.1\r\n"), "{sent}");
    for line in [
        "origin: https://secure-my-website.invalid",
        "access-control-request-method: post",
        "access-control-request-headers: content-type",
    ] {
        assert!(sent.lines().any(|one| one == line), "{line} in {sent}");
    }
    for never in ["authorization", "cookie", "content-length"] {
        assert!(!sent.contains(never), "{never} in {sent}");
    }
    let expected = PreflightResult::Allowed {
        credentials: false,
        json: true,
        methods: vec![],
    };
    assert_eq!(probe.preflight.unwrap().result, expected);
}

#[test]
fn a_preflight_allows_what_a_browser_would_let_through() {
    use ChangeMethod::{Delete, Patch, Put};
    const ORIGIN: (&str, &str) = ("access-control-allow-origin", SENT);
    const ANY: (&str, &str) = ("access-control-allow-origin", "*");
    const COOKIES: (&str, &str) = ("access-control-allow-credentials", "true");
    const EVERY_HEADER: (&str, &str) = ("access-control-allow-headers", "*");
    const EVERY_METHOD: (&str, &str) = ("access-control-allow-methods", "*");
    let allowed = |credentials, json, methods: &[ChangeMethod]| PreflightResult::Allowed {
        credentials,
        json,
        methods: methods.to_vec(),
    };
    let refused = PreflightResult::NotAllowed {};
    let headers_of = |value| ("access-control-allow-headers", value);
    let methods_of = |value| ("access-control-allow-methods", value);
    for (fields, expected) in [
        (vec![], refused.clone()),
        // The site may be read, and nothing more than a form can send.
        (vec![ORIGIN, COOKIES], refused.clone()),
        (
            vec![ORIGIN, COOKIES, methods_of("GET, POST")],
            refused.clone(),
        ),
        (
            vec![headers_of("content-type"), methods_of("PUT")],
            refused.clone(),
        ),
        (
            vec![ORIGIN, COOKIES, headers_of("X-Id , Content-Type")],
            allowed(true, true, &[]),
        ),
        (
            vec![
                ORIGIN,
                COOKIES,
                methods_of("DELETE,PUT"),
                methods_of("PATCH"),
            ],
            allowed(true, false, &[Put, Patch, Delete]),
        ),
        // Method names are compared as they are written.
        (vec![ORIGIN, methods_of("put, Patch")], refused.clone()),
        // A star is only a name when cookies are sent, so nothing passes with them.
        (
            vec![ORIGIN, COOKIES, EVERY_HEADER, EVERY_METHOD],
            allowed(false, true, &[Put, Patch, Delete]),
        ),
        (
            vec![ORIGIN, COOKIES, EVERY_HEADER, methods_of("PUT")],
            allowed(true, false, &[Put]),
        ),
        (vec![ANY, COOKIES, EVERY_HEADER], allowed(false, true, &[])),
        // One item that is no name spoils the whole list.
        (
            vec![ORIGIN, headers_of("content-type, a b")],
            refused.clone(),
        ),
        (
            vec![ORIGIN, headers_of("content-type"), methods_of("PUT, \"x\"")],
            refused.clone(),
        ),
        (
            vec![ORIGIN, headers_of(",, content-type,")],
            allowed(false, true, &[]),
        ),
    ] {
        assert_eq!(judge(&headers(&fields)), expected, "{fields:?}");
    }
}

fn saved(json: serde_json::Value) -> Option<CorsProbe> {
    serde_json::from_value::<CorsProbe>(json)
        .ok()
        .filter(CorsProbe::valid)
}

/// The same cases are read by the desktop model test, so both refuse the same files.
#[test]
fn only_probes_this_audit_can_produce_are_read_back() {
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        valid: bool,
        probe: serde_json::Value,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../tests/fixtures/cors-probe.json")).unwrap();
    assert!(cases.iter().filter(|case| !case.valid).count() > 20);
    for case in cases {
        let read = saved(case.probe.clone());
        assert_eq!(read.is_some(), case.valid, "{}", case.name);
        if let Some(probe) = read {
            assert_eq!(
                serde_json::to_value(&probe).unwrap(),
                case.probe,
                "{}",
                case.name
            );
        }
    }
}
