use super::{
    Field, FileProblem, MAX_FILE_BYTES, Mode, MtaSts, MtaStsEnd, Policy, RecordProblem, covers,
    fetch, look_up, read_file,
};
use crate::dns::{Answer, Kind};
use reqwest::Url;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
};

const RECORD: &str = "v=STSv1; id=20190723;";
const FILE: &str = "version: STSv1\r\nmode: enforce\r\nmx: mail.shop.dev\r\nmx: *.mx.example\r\nmax_age: 604800\r\n";

fn some(records: &[&str]) -> Answer<Vec<u8>> {
    Answer::Records(records.iter().map(|one| one.as_bytes().to_vec()).collect())
}

/// What the check says for these answers, in the order it asks: mail servers, the record
/// of the policy, the record of the reports. The second value tells whether it asked for
/// the file.
fn found(
    address: &str,
    answers: [Answer<Vec<u8>>; 3],
    file: Result<&str, FileProblem>,
) -> (MtaSts, bool) {
    let mut answers = Some(answers);
    let mut downloaded = false;
    let found = look_up(
        &Url::parse(address).unwrap(),
        &mut |questions| {
            let kinds: Vec<_> = questions.iter().map(|(kind, _)| *kind).collect();
            assert_eq!(kinds, [Kind::Mx, Kind::Txt, Kind::Txt]);
            answers.take().unwrap().into()
        },
        &mut |domain| {
            assert!(address.contains(domain));
            downloaded = true;
            file.clone().map(|file| file.as_bytes().to_vec())
        },
    );
    assert!(found.valid(), "{found:?}");
    let saved = serde_json::to_string(&found).unwrap();
    assert_eq!(serde_json::from_str::<MtaSts>(&saved).unwrap(), found);
    (found, downloaded)
}

fn end(servers: &[&str], record: &[&str]) -> (MtaStsEnd, bool) {
    let answers = [some(servers), some(record), Answer::Empty];
    let (found, downloaded) = found("https://www.shop.dev/", answers, Ok(FILE));
    assert_eq!(found.domain, "shop.dev");
    (found.end, downloaded)
}

#[test]
fn the_policy_names_the_mail_servers_it_leaves_out() {
    let (policy, _) = end(&["MAIL.shop.dev", "a.mx.example"], &[RECORD]);
    let complete = Policy {
        mode: Mode::Enforce,
        max_age_seconds: 604_800,
        left_out: vec![],
        left_out_count: 0,
    };
    assert_eq!(
        policy,
        MtaStsEnd::Policy {
            policy: complete.clone()
        }
    );
    let servers = [
        "mail.shop.dev",
        "g.other.example",
        "f.other.example",
        "e.other.example",
        "d.other.example",
        "c.other.example",
        "B.other.example",
        "b.other.example",
    ];
    let (policy, _) = end(&servers, &[RECORD]);
    let left_out = ["b", "c", "d", "e", "f"].map(|one| format!("{one}.other.example"));
    assert_eq!(
        policy,
        MtaStsEnd::Policy {
            policy: Policy {
                left_out: left_out.into(),
                left_out_count: 6,
                ..complete
            }
        }
    );
}

#[test]
fn a_star_stands_for_one_part_of_a_name() {
    for (pattern, server, covered) in [
        ("mail.example.com", "mail.example.com", true),
        ("Mail.Example.com", "mail.example.com", true),
        ("*.example.com", "mail.example.com", true),
        ("*.example.com", "example.com", false),
        ("*.example.com", "a.mail.example.com", false),
        ("example.com", "mail.example.com", false),
        ("*", "mail.example.com", false),
        ("", "mail.example.com", false),
    ] {
        assert_eq!(covers(pattern, server), covered, "{pattern} {server}");
    }
}

#[test]
fn only_a_record_meant_for_the_policy_is_judged() {
    let bad = |problem| (MtaStsEnd::BadRecord { problem }, false);
    let unreadable = || bad(RecordProblem::Unreadable {});
    let servers = ["mail.shop.dev"];
    // A record for every name of the domain is no attempt at a policy.
    assert_eq!(
        end(&servers, &["v=spf1 -all"]),
        (MtaStsEnd::Missing {}, false)
    );
    assert_eq!(end(&servers, &["v=spf1 -all", RECORD]).1, true);
    for record in [
        "v=STSv1",
        " v=STSv1; id=1;",
        "v=stsv1; id=1;",
        "v=STSv2; id=1;",
        "v=STSv1;",
        "v=STSv1; id=;",
        "v=STSv1; id=2019-07-23;",
        "v=STSv1; id=123456789012345678901234567890123;",
        "v=STSv1; id=-; id=1;",
    ] {
        assert_eq!(end(&servers, &[record]), unreadable(), "{record}");
    }
    assert!(end(&servers, &["v=STSv1;id=1"]).1);
    assert_eq!(
        end(&servers, &[RECORD, RECORD]),
        bad(RecordProblem::Several { count: 2 })
    );
}

#[test]
fn a_domain_without_mail_or_answers_is_not_asked_for_a_file() {
    let ask = |address: &str, servers, record| {
        let (found, downloaded) = found(address, [servers, record, Answer::Unknown], Ok(FILE));
        assert!(!downloaded);
        assert_eq!(found.reports, None);
        found.end
    };
    let shop = "https://shop.dev/";
    let no_mail = MtaStsEnd::NoMail {};
    assert_eq!(ask(shop, Answer::Empty, some(&[RECORD])), no_mail);
    assert_eq!(ask(shop, some(&[""]), some(&[RECORD])), no_mail);
    let silent = MtaStsEnd::NoAnswer {};
    assert_eq!(ask(shop, Answer::Unknown, some(&[RECORD])), silent);
    assert_eq!(ask(shop, some(&["a.b"]), Answer::Unknown), silent);
    let shared = MtaStsEnd::Shared {
        suffix: "github.io".into(),
    };
    assert_eq!(
        ask("https://shop.github.io/", Answer::Empty, Answer::Empty),
        shared
    );

    let address = Url::parse("https://intranet/").unwrap();
    let private = look_up(&address, &mut |_| panic!("asked"), &mut |_| panic!("asked"));
    assert_eq!(private.end, MtaStsEnd::NotPublic {});
    assert!(private.valid());
}

#[test]
fn reports_need_one_record_with_an_address() {
    let asks = |answer| {
        let answers = [some(&["mail.shop.dev"]), Answer::Empty, answer];
        found("https://shop.dev/", answers, Ok(FILE)).0.reports
    };
    assert_eq!(asks(Answer::Unknown), None);
    assert_eq!(asks(Answer::Empty), Some(false));
    let asking = "v=TLSRPTv1; rua=mailto:tls@shop.dev";
    assert_eq!(asks(some(&[asking, "other"])), Some(true));
    assert_eq!(asks(some(&[asking, asking])), Some(false));
    assert_eq!(asks(some(&["v=TLSRPTv1;"])), Some(false));
    assert_eq!(asks(some(&["v=TLSRPTv1; rua= "])), Some(false));
}

#[test]
fn a_file_is_read_as_senders_read_it() {
    let read = |file: &str| read_file(file.as_bytes(), &["mail.shop.dev".to_owned()]);
    let policy = |mode, max_age_seconds| {
        Ok(Policy {
            mode,
            max_age_seconds,
            left_out: vec![],
            left_out_count: 0,
        })
    };
    // Unix line ends, any order, unknown fields, empty lines and later copies.
    assert_eq!(
        read(
            "max_age:86400\n\nnote: hello\nmx:mail.shop.dev\nmode:testing\nversion:STSv1\nmode: none\nnonsense"
        ),
        policy(Mode::Testing, 86_400)
    );
    // A policy that is off needs no mail servers.
    assert_eq!(
        read("version: STSv1\nmode: none\nmax_age: 60"),
        policy(Mode::None, 60)
    );
    for (file, field) in [
        ("", Field::Version),
        ("version: STSv2\nmode: none\nmax_age: 60", Field::Version),
        (
            "\u{feff}version: STSv1\nmode: none\nmax_age: 60",
            Field::Version,
        ),
        ("Version: STSv1\nmode: none\nmax_age: 60", Field::Version),
        ("version: STSv1\nmax_age: 60", Field::Mode),
        ("version: STSv1\nmode: Enforce\nmax_age: 60", Field::Mode),
        ("version: STSv1\nmode: none", Field::MaxAge),
        ("version: STSv1\nmode: none\nmax_age: 1d", Field::MaxAge),
        (
            "version: STSv1\nmode: none\nmax_age: 12345678901",
            Field::MaxAge,
        ),
        ("version: STSv1\nmode: enforce\nmax_age: 60", Field::Mx),
    ] {
        assert_eq!(read(file), Err(FileProblem::Field { field }), "{file:?}");
    }
}

/// A server on this computer that answers one request, and the request it got.
fn server(answer: String) -> (Url, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/file", listener.local_addr().unwrap());
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
        }
        send.send(String::from_utf8(request).unwrap()).unwrap();
        let _ = stream.write_all(answer.as_bytes());
    });
    (Url::parse(&address).unwrap(), receive)
}

fn response(head: &str, body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 {head}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}")
}

#[test]
fn the_file_comes_from_one_request_and_only_as_senders_accept_it() {
    let text = "content-type: Text/Plain; charset=utf-8";
    let (address, request) = server(response(&format!("200 OK\r\n{text}"), FILE));
    assert_eq!(fetch(address).unwrap(), Ok(FILE.as_bytes().to_vec()));
    let request = request.recv().unwrap().to_ascii_lowercase();
    assert!(request.starts_with("get /file http/1.1\r\n"), "{request}");
    assert!(!request.contains("authorization") && !request.contains("cookie"));

    let long = "a".repeat(MAX_FILE_BYTES + 1);
    for (head, body, expected) in [
        ("200 OK".to_owned(), FILE, Ok(FILE.as_bytes().to_vec())),
        (
            "200 OK\r\ncontent-type: text/html".to_owned(),
            FILE,
            Err(FileProblem::NotText {}),
        ),
        (
            format!("200 OK\r\n{text}"),
            &long,
            Err(FileProblem::TooLarge {}),
        ),
        (
            "302 Found\r\nlocation: /other".to_owned(),
            "",
            Err(FileProblem::Status { status: 302 }),
        ),
        (
            "404 Not Found".to_owned(),
            "",
            Err(FileProblem::Status { status: 404 }),
        ),
    ] {
        let (address, _request) = server(response(&head, body));
        assert_eq!(fetch(address).unwrap(), expected, "{head}");
    }
}

#[test]
fn a_saved_check_that_contradicts_itself_is_refused() {
    let policy = |mode, left_out: &[&str], left_out_count| MtaStsEnd::Policy {
        policy: Policy {
            mode,
            max_age_seconds: 60,
            left_out: left_out.iter().map(|one| (*one).to_owned()).collect(),
            left_out_count,
        },
    };
    let file = |problem| MtaStsEnd::BadFile { problem };
    for end in [
        policy(Mode::Enforce, &[], 1),
        policy(Mode::Enforce, &["a.b", "c.d"], 1),
        policy(Mode::None, &["a.b"], 1),
        policy(Mode::Enforce, &["a\nb"], 1),
        file(FileProblem::Status { status: 200 }),
        file(FileProblem::Status { status: 9 }),
        file(FileProblem::Failed {
            key: "detail.csp".into(),
        }),
        MtaStsEnd::BadRecord {
            problem: RecordProblem::Several { count: 1 },
        },
        MtaStsEnd::Shared {
            suffix: "github.io".into(),
        },
    ] {
        let saved = MtaSts {
            domain: "shop.dev".into(),
            reports: None,
            end,
        };
        assert!(!saved.valid(), "{saved:?}");
    }
    let extra = r#"{"domain":"shop.dev","reports":null,"end":{"kind":"missing","more":1}}"#;
    assert!(serde_json::from_str::<MtaSts>(extra).is_err());
}
