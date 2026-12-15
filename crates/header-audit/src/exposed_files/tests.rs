use super::{ExposedFile, ExposedFiles, FileAnswer, FileResult, MAX_READ_BYTES, ask_all};
use reqwest::header::HeaderMap;
use std::io::{Read, Write};

fn content_type(value: &str) -> HeaderMap {
    let mut map = HeaderMap::new();
    if !value.is_empty() {
        map.insert("content-type", value.parse().unwrap());
    }
    map
}

#[test]
fn signatures_tell_each_file_from_pages_that_answer_every_address() {
    use ExposedFile::*;
    let page =
        b"<!doctype html><html><head><title>Shop</title></head><body>Not found</body></html>";
    let sha1 = b"3f786850e387550fdab836ed7e6dc881de23001b\n";
    let sha256 = b"6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b\n";
    let cases: &[(ExposedFile, &[u8], &str, bool)] = &[
        (Env, b"APP_KEY=base64:abc\nDB_PASSWORD=secret\n", "text/plain", true),
        (Env, b"\xef\xbb\xbf# local\r\nexport API_TOKEN = x\r\n\r\nDEBUG=\r\n", "", true),
        // A private key in quotes goes on over several lines.
        (Env, b"KEY=\"-----BEGIN KEY-----\nMIIB\n-----END KEY-----\"\nNEXT=1\n", "", true),
        (Env, b"APP_KEY=x\n", "text/html; charset=utf-8", false),
        (Env, page, "text/plain", false),
        (Env, b"var a=1;\nfunction f(){}\n", "", false),
        (Env, b"1A=x\n", "", false),
        (Env, b"# only a comment\n", "", false),
        (Env, b"", "", false),
        (Env, b"A=\xff\n", "", false),
        (GitHead, b"ref: refs/heads/main\n", "", true),
        (GitHead, sha1, "", true),
        (GitHead, sha256, "", true),
        (GitHead, b"3f786850e387550fdab836ed7e6dc881de23001\n", "", false),
        (GitHead, b"ref: heads/main\n", "", false),
        (GitHead, page, "", false),
        (
            GitConfig,
            b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
            "",
            true,
        ),
        (GitConfig, b"[core]\n\tbare = false\n", "", false),
        (Htpasswd, b"admin:$apr1$abc$def\nops:$2y$05$xyz\n", "", true),
        (Htpasswd, b"old:abJnggxhB/yWI\nsha:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n", "", true),
        (Htpasswd, b"admin:plain-text-password\n", "", false),
        (Htpasswd, b":$apr1$abc$def\n", "", false),
        (Htpasswd, page, "", false),
        (HgRequires, b"dotencode\nfncache\ngeneraldelta\nrevlogv1\nstore\n", "", true),
        (HgRequires, b"revlogv1\n", "", true),
        (HgRequires, b"fncache\n", "", false),
        (HgRequires, b"Store\n", "", false),
        (SvnDb, b"SQLite format 3\0\x10\0\x01\x01", "", true),
        (SvnDb, b"SQLite format 3 ", "", false),
        (ServerStatus, b"<html><head>\n<title>Apache Status</title>\n</head>", "", true),
        (ServerStatus, b"<body><h1>Apache Server Status for shop.test (via 10.0.0.1)</h1>", "", true),
        (ServerStatus, page, "", false),
        (
            Phpinfo,
            b"<title>PHP 8.4.1 - phpinfo()</title></head><body><h1 class=\"p\">PHP Version 8.4.1</h1>",
            "text/html",
            true,
        ),
        (Phpinfo, b"<title>PHP 8.4.1 - phpinfo()</title>", "", false),
        (DsStore, b"\0\0\0\x01Bud1\0\0\x10\0", "", true),
        (DsStore, b"\0\0\0\x02Bud1", "", false),
        (DsStore, b"Bud1", "", false),
    ];
    for (file, bytes, kind, expected) in cases {
        let headers = content_type(kind);
        assert_eq!(
            file.matches(bytes, true, &headers),
            *expected,
            "{file:?} {:?}",
            String::from_utf8_lossy(bytes)
        );
    }
    // No signature takes a page that a site shows for every address.
    for file in ExposedFile::ALL {
        assert!(
            !file.matches(page, true, &content_type("text/html")),
            "{file:?}"
        );
    }
}

#[test]
fn a_line_or_a_character_cut_by_the_read_limit_is_not_judged() {
    let mut env = "A=1\n".repeat(MAX_READ_BYTES / 4 - 1).into_bytes();
    env.extend_from_slice(b"BROKEN LINE");
    assert!(ExposedFile::Env.matches(&env, false, &HeaderMap::new()));
    assert!(!ExposedFile::Env.matches(&env, true, &HeaderMap::new()));
    // A two-byte character cut after its first byte.
    let mut cut = "A=1\n".repeat(10).into_bytes();
    cut.extend_from_slice(b"B=\xc3");
    assert!(ExposedFile::Env.matches(&cut, false, &HeaderMap::new()));
    assert!(!ExposedFile::Env.matches(&cut, true, &HeaderMap::new()));
}

/// Answers each connection with what `answer` returns for its path, and sends
/// the path on.
fn server(answer: fn(&str) -> Vec<u8>) -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = [0; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
            assert!(!request.to_ascii_lowercase().contains("\r\nauthorization:"));
            assert!(!request.to_ascii_lowercase().contains("\r\ncookie:"));
            let _ = sent.send(path.clone());
            // The client stops reading a large body, so this may fail.
            let _ = stream.write_all(&answer(&path));
        }
    });
    (format!("http://127.0.0.1:{port}"), received)
}

fn client() -> reqwest::blocking::Client {
    crate::client_builder(crate::tls::config().unwrap())
        .build()
        .unwrap()
}

fn response(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn paths(count: usize) -> Vec<String> {
    ExposedFile::ALL[..count]
        .iter()
        .map(|file| file.path().to_owned())
        .collect()
}

#[test]
fn every_file_is_asked_once_in_order_and_only_its_contents_count() {
    let (origin, asked) = server(|path| match path {
        "/.git/HEAD" => response("200 OK", "", b"ref: refs/heads/main\n"),
        // A redirect is not followed.
        "/.env" => response("302 Found", "Location: /.env.bak\r\n", b""),
        "/phpinfo.php" => response(
            "200 OK",
            "Content-Type: text/html\r\n",
            b"<html>shop</html>",
        ),
        _ => response("404 Not Found", "", b"missing"),
    });
    let files = ask_all(&client(), &origin);
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), paths(9));
    assert_eq!(files.origin, origin);
    let expected: Vec<_> = ExposedFile::ALL
        .iter()
        .map(|&file| match file {
            ExposedFile::GitHead => (file, Some(200), FileResult::Found {}),
            ExposedFile::Env => (file, Some(302), FileResult::NotFound {}),
            ExposedFile::Phpinfo => (file, Some(200), FileResult::NotFound {}),
            _ => (file, Some(404), FileResult::NotFound {}),
        })
        .collect();
    let got: Vec<_> = files
        .answers
        .iter()
        .map(|a| (a.file, a.status, a.result.clone()))
        .collect();
    assert_eq!(got, expected);
    assert!(files.valid());
}

#[test]
fn a_large_file_is_read_only_up_to_the_limit() {
    let (origin, _) = server(|path| match path {
        "/.env" => response("200 OK", "", "SECRET=1\n".repeat(200_000).as_bytes()),
        _ => response("404 Not Found", "", b""),
    });
    let files = ask_all(&client(), &origin);
    assert_eq!(files.answers[0].result, FileResult::Found {});
    assert_eq!(files.answers.len(), 9);
}

#[test]
fn a_rate_limit_or_a_failed_request_ends_the_list() {
    let (origin, asked) = server(|path| match path {
        "/.git/config" => response("429 Too Many Requests", "Retry-After: 60\r\n", b""),
        _ => response("404 Not Found", "", b""),
    });
    let files = ask_all(&client(), &origin);
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), paths(3));
    assert_eq!(files.answers.len(), 3);
    assert_eq!(files.answers[2].result, FileResult::RateLimited {});
    assert_eq!(files.answers[2].status, Some(429));
    assert!(files.valid());

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let files = ask_all(&client(), &origin);
    assert_eq!(
        files.answers,
        [FileAnswer {
            file: ExposedFile::Env,
            status: None,
            result: FileResult::Failed {
                key: "error.connection".into()
            },
        }]
    );
    assert!(files.valid());
}

#[test]
fn rows_show_each_file_asked_and_the_files_not_asked() {
    let files = ExposedFiles {
        origin: "https://shop.test".into(),
        answers: vec![
            FileAnswer {
                file: ExposedFile::Env,
                status: Some(200),
                result: FileResult::Found {},
            },
            FileAnswer {
                file: ExposedFile::GitHead,
                status: Some(429),
                result: FileResult::RateLimited {},
            },
        ],
    };
    assert!(files.valid());
    let language = crate::text::Language::En;
    let rows = files.display_rows(language);
    let labels: Vec<_> = rows.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(
        labels,
        [
            language.text("exposedFiles.origin"),
            "/.env",
            "/.git/HEAD",
            language.text("exposedFiles.rest"),
        ]
    );
    assert!(rows[1].1.contains("200"), "{}", rows[1].1);
    assert!(
        rows[3].1.contains("/.git/config, /.htpasswd"),
        "{}",
        rows[3].1
    );
    assert!(rows[3].1.contains("/.DS_Store, because"), "{}", rows[3].1);
    assert!(
        rows.iter().all(|(_, value)| !value.contains('{')),
        "{rows:?}"
    );
}

fn saved(json: serde_json::Value) -> Option<ExposedFiles> {
    serde_json::from_value::<ExposedFiles>(json)
        .ok()
        .filter(ExposedFiles::valid)
}

/// The same cases are read by the desktop model test, so both refuse the same files.
#[test]
fn only_answers_this_probe_can_produce_are_read_back() {
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        valid: bool,
        files: serde_json::Value,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../tests/fixtures/exposed-files.json")).unwrap();
    assert!(cases.iter().filter(|case| !case.valid).count() > 15);
    for case in cases {
        let read = saved(case.files.clone());
        assert_eq!(read.is_some(), case.valid, "{}", case.name);
        if let Some(files) = read {
            assert_eq!(
                serde_json::to_value(&files).unwrap(),
                case.files,
                "{}",
                case.name
            );
        }
    }
}
