//! Every place that can reach a network, and what the README says it sends.
//!
//! The program is a network client, so this is not a promise of silence. It is a lock on
//! the surface: a new way out has to be written down here, and a new request has to be
//! described in the README first.
//!
//! What this cannot see: what a dependency sends by itself, and an address put together
//! at run time. The system may also ask whether a certificate was revoked while it
//! verifies one. `network_observer.rs` watches what the finished program sends.

use super::{
    code::{line_of, names_after, places},
    layers::linked,
    repository::{Source, crates, files, json, read, shipped_rust, shipped_scripts, toml},
};
use std::collections::{BTreeMap, BTreeSet};

/// Names that reach a network, change how it is reached or start another program.
const WAYS: &[(&str, &[&str])] = &[
    (
        "an HTTP client",
        &[
            "Client::builder",
            "Client::new",
            "Client::default",
            "reqwest::get",
            "blocking::get",
        ],
    ),
    ("a QUIC connection", &["quinn::", "h3::", "h3_quinn::"]),
    (
        "a name lookup",
        &["lookup_host", "to_socket_addrs", "ToSocketAddrs"],
    ),
    ("a DNS question", &["hickory_resolver::"]),
    (
        "a socket",
        &[
            "TcpStream",
            "TcpListener",
            "TcpSocket",
            "UdpSocket",
            "UnixStream",
            "UnixListener",
        ],
    ),
    (
        "its own certificate check",
        &["ServerCertVerifier", "dangerous()"],
    ),
    (
        "weaker requests",
        &[
            "danger_accept_invalid_certs",
            "danger_accept_invalid_hostnames",
            "tls_danger_accept_invalid_certs",
            "tls_danger_accept_invalid_hostnames",
            "cookie_store",
            "cookie_provider",
            "Proxy::",
        ],
    ),
    ("the browser", &["webbrowser::"]),
    (
        "another program",
        &["Command::new", "ShellExecuteW", "CreateProcessW"],
    ),
];

/// The only files that may use each of them.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "crates/header-audit/src/lib.rs",
        "an HTTP client",
        "the one place that sets a client up, for every request",
    ),
    (
        "crates/header-audit/src/protocol.rs",
        "a QUIC connection",
        "the HTTP/3 check, only when asked for",
    ),
    (
        "crates/header-audit/src/protocol.rs",
        "a name lookup",
        "the HTTP/3 check connects without the HTTP client",
    ),
    (
        "crates/header-audit/src/dns.rs",
        "a DNS question",
        "the standard library can only look up addresses, not other records",
    ),
    (
        "crates/header-audit/src/dns/client.rs",
        "a DNS question",
        "sets up the servers of this computer, the only place that does",
    ),
    (
        "crates/header-audit/src/dns/own_servers.rs",
        "a DNS question",
        "asks the servers of the domain when those of this computer cut an answer",
    ),
    (
        "crates/header-audit/src/old_tls.rs",
        "a socket",
        "offers versions of TLS that no TLS library here can speak any more",
    ),
    (
        "crates/header-audit/src/ipv6.rs",
        "a socket",
        "tries whether the site accepts a connection over IPv6, and sends nothing over it",
    ),
    (
        "crates/header-audit/src/tls.rs",
        "its own certificate check",
        "keeps the dates of a certificate and leaves the verdict to the system",
    ),
    (
        "apps/desktop/src-tauri/src/main.rs",
        "the browser",
        "opens the two pages of the project when their button is pressed",
    ),
    (
        "crates/process-supervisor/src/launch.rs",
        "another program",
        "starts a browser, which no program uses yet",
    ),
];

fn ways_out(sources: &[Source]) -> BTreeMap<(&str, &'static str), usize> {
    let mut found = BTreeMap::new();
    for source in sources {
        for (kind, names) in WAYS {
            let first = names
                .iter()
                .flat_map(|name| places(&source.text, name))
                .min();
            if let Some(at) = first {
                found.insert((source.path.as_str(), *kind), line_of(&source.text, at));
            }
        }
    }
    found
}

#[test]
fn the_network_is_reached_only_from_the_listed_places() {
    let found = ways_out(shipped_rust());
    let listed: BTreeSet<_> = ALLOWED
        .iter()
        .map(|(path, kind, _)| (*path, *kind))
        .collect();
    let new: Vec<_> = found
        .iter()
        .filter(|(place, _)| !listed.contains(*place))
        .collect();
    assert!(
        new.is_empty(),
        "not in ALLOWED, by file, kind and line: {new:#?}"
    );
    let gone: Vec<_> = listed
        .iter()
        .filter(|place| !found.contains_key(*place))
        .collect();
    assert!(
        gone.is_empty(),
        "ALLOWED lists what is no longer there: {gone:#?}"
    );
}

#[test]
fn every_way_out_is_noticed() {
    for (kind, names) in WAYS {
        for name in *names {
            let source = Source {
                path: "a.rs".into(),
                text: format!("fn a() {{}}\nlet b = {name}(c);"),
            };
            let found = ways_out(std::slice::from_ref(&source));
            assert_eq!(found.get(&("a.rs", *kind)), Some(&2), "{name}");
        }
    }
    let harmless = Source {
        path: "a.rs".into(),
        text: "let client = client_builder(b); Command::news(); my_quinn::a(); IpAddr::V4(c)"
            .into(),
    };
    assert!(ways_out(&[harmless]).is_empty());
}

/// The names of an address open nothing. Three files do more with the standard library.
#[test]
fn the_standard_library_opens_a_connection_only_where_it_is_listed() {
    const ADDRESSES: &[&str] = &["IpAddr", "Ipv4Addr", "Ipv6Addr", "SocketAddr"];
    const MORE: &[(&str, &[&str])] = &[
        ("/protocol.rs", &["lookup_host"]),
        // Tries whether the port of the site accepts a connection, and closes it. The
        // UDP socket only shows the address of this computer, and sends nothing.
        ("/ipv6.rs", &["TcpStream", "UdpSocket"]),
        ("/old_tls.rs", &["TcpStream"]),
    ];
    for source in shipped_rust() {
        for path in ["std::net::", "tokio::net::"] {
            for (at, name) in names_after(&source.text, path) {
                let listed = MORE.iter().any(|(file, names)| {
                    source.path.ends_with(file) && names.contains(&name.as_str())
                });
                assert!(
                    ADDRESSES.contains(&name.as_str()) || listed,
                    "{}:{} uses {path}{name}",
                    source.path,
                    line_of(&source.text, at)
                );
            }
        }
    }
}

const README: &str = "README.md";
const PROMISE: &str = "## What it sends and what it keeps";

/// Every place that sends a request or opens a connection, how many it does it from, and
/// the words of the README that tell people about it.
const REQUESTS: &[(&str, usize, &str)] = &[
    ("lib.rs", 1, "`GET` requests to the addresses you enter"),
    (
        "http_entry.rs",
        1,
        "one `GET` of `http://` of the same host",
    ),
    (
        "security_txt.rs",
        1,
        "one `GET` of `/.well-known/security.txt`",
    ),
    (
        "cors_probe.rs",
        1,
        "naming another site in the `Origin` header",
    ),
    (
        "cors_probe/preflight.rs",
        1,
        "one `OPTIONS` request, the question a browser asks",
    ),
    (
        "mta_sts.rs",
        1,
        "one `GET` of `/.well-known/mta-sts.txt` on the `mta-sts` name of the domain",
    ),
    (
        "ipv6.rs",
        1,
        "opens a connection to one of them and closes it without sending anything",
    ),
    (
        "exposed_files/ask.rs",
        1,
        "Only when you turn on looking for exposed files",
    ),
    (
        "pages/site.rs",
        1,
        "One page, `robots.txt` and the sitemaps of the same site",
    ),
    ("protocol.rs", 1, "One `HEAD` request to `/` over HTTP/3"),
    (
        "old_tls.rs",
        1,
        "one or two connections to the site that offer only TLS 1.1 and TLS 1.0",
    ),
    (
        "dns/client.rs",
        2,
        "asks the DNS servers this computer is set to use for",
    ),
    (
        "dns/own_servers.rs",
        3,
        "it asks up to three DNS servers of the domain itself the same question",
    ),
    (
        "preload_list.rs",
        1,
        "one `GET` to `https://hstspreload.org` for each public host",
    ),
];

fn requests(code: &str) -> usize {
    [
        ".send()",
        ".execute(",
        ".send_request(",
        "short.lookup(",
        "long.lookup(",
        "client.lookup(",
        "TcpStream::connect_timeout",
    ]
    .iter()
    .map(|name| places(code, name).len())
    .sum()
}

/// A section of a Markdown file as one line, up to the next heading of its level.
fn section(text: &str, heading: &str) -> String {
    let (_, rest) = text
        .split_once(heading)
        .unwrap_or_else(|| panic!("{heading} is gone"));
    let section = rest.split("\n## ").next().unwrap_or_default();
    section.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn every_request_is_described_in_the_readme() {
    let mut found = BTreeMap::new();
    for source in shipped_rust() {
        let count = requests(&source.text);
        if count > 0 {
            found.insert(
                source.path.trim_start_matches("crates/header-audit/src/"),
                count,
            );
        }
    }
    let listed = REQUESTS
        .iter()
        .map(|(file, count, _)| (*file, *count))
        .collect();
    assert_eq!(
        found, listed,
        "describe a new request in {README}, then list it in REQUESTS"
    );

    let promise = section(&read(README), PROMISE);
    for (file, _, words) in REQUESTS {
        assert!(
            promise.contains(words),
            "{README} no longer says what {file} sends: {words}"
        );
    }
    assert_eq!(section("# a\n## b\nc\n  d\n## e\nf", "## b"), "c d");
}

/// Crates that would open a connection this file knows nothing about.
const REFUSED_CRATES: &[&str] = &[
    "async-std",
    "attohttpc",
    "curl",
    "isahc",
    "native-tls",
    "openssl",
    "sentry",
    "surf",
    "tauri-plugin-http",
    "tauri-plugin-opener",
    "tauri-plugin-shell",
    "tauri-plugin-updater",
    "tauri-plugin-websocket",
    "tokio-tungstenite",
    "trust-dns-resolver",
    "tungstenite",
    "ureq",
];

fn locked(lock: &toml::Table) -> BTreeSet<String> {
    let packages = lock["package"].as_array().expect("a list of packages");
    packages
        .iter()
        .filter_map(|package| Some(package.get("name")?.as_str()?.to_owned()))
        .collect()
}

#[test]
fn no_other_network_client_is_in_the_build() {
    let names = locked(&toml("Cargo.lock"));
    assert!(
        names.len() >= 300 && names.contains("reqwest"),
        "read {} packages",
        names.len()
    );
    let found: Vec<_> = REFUSED_CRATES
        .iter()
        .filter(|name| names.contains(**name))
        .collect();
    assert!(found.is_empty(), "{found:?}");
    // The engine alone links what sends a request.
    for folder in crates()
        .iter()
        .filter(|folder| *folder != "crates/header-audit/")
    {
        let linked = linked(&toml(&format!("{folder}Cargo.toml")));
        for client in ["reqwest", "quinn", "h3", "hyper", "hickory-resolver"] {
            assert!(!linked.contains(client), "{folder} links {client}");
        }
    }
}

#[test]
fn dependencies_are_built_without_features_that_reach_further() {
    let engine = toml("crates/header-audit/Cargo.toml");
    let client = &engine["dependencies"]["reqwest"];
    // Off by default are cookies, SOCKS and brotli. On by default is the proxy of the system.
    assert_eq!(client["default-features"].as_bool(), Some(false));
    assert_eq!(
        features(client),
        ["blocking", "http2", "rustls-no-provider"]
    );
    // Off by default are the public servers reached over TLS or HTTPS.
    let resolver = &engine["dependencies"]["hickory-resolver"];
    assert_eq!(resolver["default-features"].as_bool(), Some(false));
    assert_eq!(features(resolver), ["system-config", "tokio"]);

    let cli = toml("apps/cli/Cargo.toml");
    let windows = &cli["target"]["cfg(windows)"]["dependencies"]["windows-sys"];
    assert_eq!(
        features(windows),
        ["Win32_Foundation", "Win32_System_Console"]
    );
}

fn features(dependency: &toml::Value) -> Vec<&str> {
    let list = dependency["features"]
        .as_array()
        .expect("a list of features");
    list.iter().filter_map(toml::Value::as_str).collect()
}

#[test]
fn the_window_may_only_call_its_own_backend() {
    let files = files(|path| path.starts_with("apps/desktop/src-tauri/capabilities/"));
    let paths: Vec<_> = files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(paths, ["apps/desktop/src-tauri/capabilities/main.json"]);
    // The commands of the program itself need none. Each one here would be a command of
    // Tauri that a page in the window could call.
    assert_eq!(json(paths[0])["permissions"], serde_json::json!([]));

    let config = json("apps/desktop/src-tauri/tauri.conf.json");
    assert_eq!(config.get("plugins"), None, "a plugin is configured");
    let policy = config["app"]["security"]["csp"].as_str().expect("a policy");
    assert_eq!(remote_sources(policy), Vec::<String>::new(), "{policy}");
    assert!(policy.starts_with("default-src 'self';"), "{policy}");
}

/// The sources of a policy that leave the window. `ipc:` and its Windows form are how the
/// window calls the backend, and `data:` holds its content itself.
fn remote_sources(policy: &str) -> Vec<String> {
    const LOCAL: &[&str] = &["'self'", "'none'", "ipc:", "http://ipc.localhost", "data:"];
    let directives = policy
        .split(';')
        .flat_map(|directive| directive.split_whitespace().skip(1));
    directives
        .filter(|source| !LOCAL.contains(source))
        .map(str::to_owned)
        .collect()
}

/// Names a page reaches a network with.
const PAGE_WAYS: &[&str] = &[
    "EventSource",
    "RTCPeerConnection",
    "WebSocket",
    "WebTransport",
    "Worker",
    "XMLHttpRequest",
    "fetch",
    "importScripts",
    "sendBeacon",
    "serviceWorker",
    "window.open",
];

fn page_ways(scripts: &[Source]) -> Vec<String> {
    let mut found = Vec::new();
    for script in scripts {
        for name in PAGE_WAYS {
            for at in places(&script.text, name) {
                found.push(format!(
                    "{}:{} {name}",
                    script.path,
                    line_of(&script.text, at)
                ));
            }
        }
    }
    found
}

#[test]
fn the_window_itself_sends_nothing() {
    let planted = Source {
        path: "a.ts".into(),
        text: "await fetch(b);\nprefetched();\nnavigator.sendBeacon(c);".into(),
    };
    assert_eq!(page_ways(&[planted]), ["a.ts:1 fetch", "a.ts:3 sendBeacon"]);
    assert_eq!(page_ways(&shipped_scripts()), Vec::<String>::new());

    let package = json("package.json");
    let packages = package["dependencies"].as_object().expect("dependencies");
    let names: Vec<_> = packages.keys().map(String::as_str).collect();
    assert_eq!(names, ["@tauri-apps/api", "react", "react-dom"]);
}

#[test]
fn a_policy_that_reaches_out_is_noticed() {
    let policy = "default-src 'self'; connect-src ipc: https://a.test; img-src data: *";
    assert_eq!(remote_sources(policy), ["https://a.test", "*"]);
}
