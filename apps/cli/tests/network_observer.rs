//! Watches what the finished program sends, from the other end of the connection.
//!
//! The README promises what a scan sends and that everything else sends nothing. Here
//! the real program runs against servers on this computer that write down every
//! connection, so a request nobody described shows up whatever code sent it.
//!
//! What this cannot see: a connection to another address than these servers, and what an
//! `https://` scan sends after the handshake, because the program accepts no certificate
//! made for a test. `tests/guards/network.rs` lists every place in the code that can open
//! a connection, and the tests of the engine cover the requests over HTTPS.

use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

/// What arrived over one connection.
#[derive(Debug, PartialEq)]
enum Seen {
    Request {
        line: String,
        headers: Vec<String>,
    },
    /// The start of a TLS handshake, which hides everything after it.
    Handshake,
    Nothing,
}

/// A server that answers any number of connections and notes each of them.
struct Observer {
    address: String,
    finished: Arc<AtomicBool>,
    worker: JoinHandle<Vec<Seen>>,
}

impl Observer {
    /// `answer` gives the response to a path, or nothing to hang up without one.
    fn start(answer: impl Fn(&str) -> Option<String> + Send + 'static) -> Self {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let address = server.local_addr().unwrap().to_string();
        let finished = Arc::new(AtomicBool::new(false));
        let stop = finished.clone();
        let worker = std::thread::spawn(move || {
            let mut seen = Vec::new();
            loop {
                match server.accept() {
                    Ok((stream, _)) => seen.push(serve(stream, &answer)),
                    // Every connection of a program that has ended is already waiting.
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        if stop.load(Ordering::Acquire) {
                            return seen;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        });
        Self {
            address,
            finished,
            worker,
        }
    }

    fn finish(self) -> Vec<Seen> {
        self.finished.store(true, Ordering::Release);
        self.worker.join().unwrap()
    }
}

fn serve(mut stream: TcpStream, answer: impl Fn(&str) -> Option<String>) -> Seen {
    const HANDSHAKE: u8 = 0x16;
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
        request.push(byte[0]);
        if request[0] == HANDSHAKE {
            return Seen::Handshake;
        }
    }
    let request = String::from_utf8(request).unwrap();
    let mut lines = request.lines().map(str::to_owned);
    let Some(line) = lines.next() else {
        return Seen::Nothing;
    };
    let path = line.split(' ').nth(1).unwrap_or_default();
    if let Some(response) = answer(path) {
        stream.write_all(response.as_bytes()).unwrap();
    }
    Seen::Request {
        headers: lines.filter(|line| !line.is_empty()).collect(),
        line,
    }
}

/// The request lines. Anything else that arrived fails the test.
fn lines(seen: &[Seen]) -> Vec<&str> {
    seen.iter()
        .map(|seen| match seen {
            Seen::Request { line, .. } => line.as_str(),
            other => panic!("{other:?} instead of a request"),
        })
        .collect()
}

/// A response that sets a cookie, so every request after it could give it back.
fn response(status: &str, headers: &str, body: &str) -> Option<String> {
    Some(format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nSet-Cookie: seen=1; Path=/\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ))
}

/// Runs the program with a proxy of its own in the environment, which it has to ignore.
/// Returns its exit code.
fn run(arguments: &[&str]) -> i32 {
    let proxy = Observer::start(|_| None);
    let address = format!("http://{}", proxy.address);
    let mut command = Command::new(env!("CARGO_BIN_EXE_secure-my-website"));
    command.env_remove("NO_PROXY").env_remove("no_proxy");
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        command.env(name, &address);
        command.env(name.to_lowercase(), &address);
    }
    let output = command.args(arguments).output().unwrap();
    assert_eq!(proxy.finish(), [], "{arguments:?} used the proxy");
    output.status.code().unwrap()
}

#[test]
fn the_observer_notes_every_connection() {
    let observer = Observer::start(|path| response("200 OK", "", path));
    let send = |bytes: &[u8]| {
        let mut stream = TcpStream::connect(&observer.address).unwrap();
        stream.write_all(bytes).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        // A connection the observer closes early may end in an error here.
        let _ = stream.read_to_string(&mut answer);
        answer
    };
    assert!(send(b"GET /a HTTP/1.1\r\nHost: b\r\n\r\n").ends_with("\r\n\r\n/a"));
    send(b"");
    send(b"\x16");
    let request = Seen::Request {
        line: "GET /a HTTP/1.1".into(),
        headers: vec!["Host: b".into()],
    };
    assert_eq!(observer.finish(), [request, Seen::Nothing, Seen::Handshake]);
}

#[test]
fn a_scan_asks_for_each_address_once_and_loads_nothing_else() {
    let page = "<script src=/app.js></script><link rel=stylesheet href=/a.css><img src=/b.png><iframe src=/c></iframe><a href=/d>d</a>";
    let observer = Observer::start(move |_| response("200 OK", "", page));
    let address = format!("http://{}", observer.address);
    let first = format!("{address}/one?query=1#part");
    let second = format!("{address}/two");
    assert_eq!(run(&[&first, &second]), 1);
    let seen = observer.finish();
    assert_eq!(
        lines(&seen),
        ["GET /one?query=1 HTTP/1.1", "GET /two HTTP/1.1"]
    );
}

/// The names of the headers a request may have. A name that is not here says something
/// about the person or the scan that the README does not mention.
const HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "connection",
    "host",
    "user-agent",
];

#[test]
fn requests_say_nothing_about_the_person_or_the_answers_before() {
    let observer = Observer::start(|path| match path {
        "/" => response("302 Found", "Location: /shop/\r\n", ""),
        "/shop/" => response("200 OK", "", "<script src=/shop/app.js></script>"),
        _ => response("404 Not Found", "", ""),
    });
    let address = format!("http://{}/", observer.address);
    run(&[&address, "--exposed-files"]);
    let seen = observer.finish();
    assert_eq!(lines(&seen)[..2], ["GET / HTTP/1.1", "GET /shop/ HTTP/1.1"]);
    assert!(seen.len() > 50, "only {} requests", seen.len());
    for request in &seen {
        let Seen::Request { line, headers } = request else {
            unreachable!()
        };
        for header in headers {
            let (name, value) = header.split_once(": ").unwrap();
            let name = name.to_lowercase();
            assert!(HEADERS.contains(&name.as_str()), "{line} sends {header}");
            if name == "user-agent" {
                assert_eq!(
                    value,
                    concat!("SecureMyWebsite/", env!("CARGO_PKG_VERSION"))
                );
            }
            // Of the requests that would share a connection over HTTP/2.
            if name == "connection" {
                assert_eq!(value, "close");
            }
        }
    }
}

#[test]
fn another_site_is_never_asked() {
    let other = Observer::start(|_| response("200 OK", "", ""));
    let location = format!("Location: http://{}/\r\n", other.address);
    let observer = Observer::start(move |_| response("302 Found", &location, ""));
    run(&[&format!("http://{}/", observer.address), "--exposed-files"]);
    assert_eq!(lines(&observer.finish())[0], "GET / HTTP/1.1");
    assert_eq!(other.finish(), []);
}

#[test]
fn a_request_without_an_answer_is_not_repeated() {
    let observer = Observer::start(|_| None);
    let address = format!("http://{}/", observer.address);
    assert_eq!(run(&[&address]), 2);
    assert_eq!(lines(&observer.finish()), ["GET / HTTP/1.1"]);
}

#[test]
fn an_https_address_is_never_asked_without_encryption() {
    let observer = Observer::start(|_| response("200 OK", "", ""));
    let address = format!("https://{}/", observer.address);
    assert_eq!(run(&[&address, "--exposed-files"]), 2);
    let seen = observer.finish();
    assert!(!seen.is_empty(), "the address was not asked at all");
    assert!(seen.iter().all(|seen| *seen == Seen::Handshake), "{seen:?}");
}

#[test]
fn everything_but_a_scan_sends_nothing() {
    let observer = Observer::start(|_| response("200 OK", "", ""));
    let address = format!("http://{}/", observer.address);
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    let (report, project, pages) = (path("report.json"), path("scan.json"), path("pages.txt"));
    std::fs::write(&pages, &address).unwrap();
    run(&[&address, "--json", "--output", &report]);
    for arguments in [
        &["--help"][..],
        &["--version"],
        &[&address, "--dry-run"],
        &[&address, "--exposed-files", "--dry-run"],
        &["https://example.com/", "--preload-list", "--dry-run"],
        &["--sitemap", &address, "--dry-run"],
        &["--find-pages", &address, "--dry-run"],
        &["--report", &report],
        &["--report", &report, "--compare", &report],
        &["--report", &report, "--baseline", &report],
        &[&address, "--save-project", &project],
        &["--project", &project, "--dry-run"],
        &["--pages-from", &pages, "--save-url-list", &path("list.txt")],
        &[&address, "--no-such-option"],
    ] {
        let code = run(arguments);
        assert_eq!(
            code == 2,
            arguments.contains(&"--no-such-option"),
            "{arguments:?}: {code}"
        );
    }
    // The one request of the scan that made the report.
    assert_eq!(lines(&observer.finish()), ["GET / HTTP/1.1"]);
}
