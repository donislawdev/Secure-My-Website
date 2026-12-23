use super::{Answer, CaaRecord, Clients, RecordType, bytes, run};
use hickory_resolver::{
    TokioResolver,
    config::{NameServerConfig, ProtocolConfig, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
    proto::{
        op::{Message, ResponseCode},
        rr::{
            Name, RData, Record,
            rdata::{A, CAA, CNAME, MX, NS, NULL, TXT},
        },
    },
};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, UdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

fn issue(value: &str) -> CAA {
    let mut record = CAA::new_issue(false, None, Vec::new());
    record.value = value.as_bytes().to_vec();
    record
}

/// One text record made of several strings.
fn strings(parts: &[&str]) -> RData {
    RData::TXT(TXT::try_new(parts.iter().map(|part| part.as_bytes())).unwrap())
}

/// One of the records of a domain that proves itself to many services.
fn large(number: usize) -> RData {
    strings(&[&format!("service-{number}-verification={}", "x".repeat(60))])
}

/// The records of `name`, or a code that says why there are none.
fn zone(name: &str) -> Result<Vec<RData>, ResponseCode> {
    match name {
        "shop.test." => Ok(vec![RData::CAA(issue("ca.test"))]),
        "alias.test." => Ok(vec![
            RData::CNAME(CNAME(Name::from_ascii("shop.test.").unwrap())),
            RData::CAA(issue("ca.test")),
        ]),
        "mail.test." => Ok(vec![
            strings(&["v=spf1 ip4:192.0.2.1", "0 -all"]),
            strings(&["other"]),
        ]),
        "large.test." | "_mail.long.test." | "_mail.home.test." => Ok((0..40).map(large).collect()),
        "long.test." => Ok(["ns1.home.test.", "ns2.home.test.", "ns1.long.test."]
            .map(|server| RData::NS(NS(Name::from_ascii(server).unwrap())))
            .into()),
        "home.test." => Ok(vec![RData::NS(NS(
            Name::from_ascii("ns1.home.test.").unwrap()
        ))]),
        "ns1.home.test." => Ok(vec![RData::A(A::new(127, 0, 0, 1))]),
        "ns2.home.test." => Ok(vec![RData::A(A::new(192, 168, 1, 1))]),
        "ns1.long.test." => Ok(vec![RData::A(A::new(198, 41, 0, 4))]),
        "servers.test." => Ok(vec![
            RData::MX(MX::new(10, Name::from_ascii("Mail.shop.test.").unwrap())),
            RData::MX(MX::new(0, Name::root())),
        ]),
        "signed.test." => Ok(vec![RData::Unknown {
            code: RecordType::DS,
            rdata: NULL::with(vec![0x30, 0x39, 13, 2, 0xab]),
        }]),
        "empty.test." => Ok(Vec::new()),
        "broken.test." => Err(ResponseCode::ServFail),
        _ => Err(ResponseCode::NXDomain),
    }
}

/// The answer to a question, or none for `silent.test`.
fn answer(question: &[u8], asked: &Mutex<Vec<String>>) -> Option<Message> {
    let question = Message::from_vec(question).unwrap();
    let query = question.queries[0].clone();
    let name = query.name().to_ascii();
    asked.lock().unwrap().push(name.clone());
    if name == "silent.test." {
        return None;
    }
    let mut answer = Message::response(question.metadata.id, question.metadata.op_code);
    answer.add_query(query.clone());
    match zone(&name) {
        Ok(records) => {
            let owner = query.name().clone();
            answer.add_answers(
                records
                    .into_iter()
                    .map(|data| Record::from_rdata(owner.clone(), 60, data)),
            );
        }
        Err(code) => answer.metadata.response_code = code,
    }
    Some(answer)
}

/// A DNS server on this computer, over UDP and TCP on one port. It keeps the names
/// it was asked for. An answer too large for UDP comes empty and marked as cut.
fn server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let (udp, tcp) = std::iter::repeat_with(|| {
        // TCP first: Windows keeps whole ranges of TCP ports for itself.
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind(tcp.local_addr().unwrap());
        udp.ok().map(|udp| (udp, tcp))
    })
    .take(20)
    .flatten()
    .next()
    .unwrap();
    let port = udp.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    std::thread::spawn(move || {
        let mut buffer = [0; 2048];
        while let Ok((read, from)) = udp.recv_from(&mut buffer) {
            let Some(mut answer) = answer(&buffer[..read], &seen) else {
                continue;
            };
            if answer.to_vec().unwrap().len() > 1232 {
                answer.answers.clear();
                answer.metadata.truncation = true;
            }
            let _ = udp.send_to(&answer.to_vec().unwrap(), from);
        }
    });
    let seen = Arc::clone(&asked);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = tcp.accept() {
            let mut length = [0; 2];
            stream.read_exact(&mut length).unwrap();
            let mut question = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut question).unwrap();
            let bytes = answer(&question, &seen).unwrap().to_vec().unwrap();
            let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
            stream.write_all(&[&length[..], &bytes].concat()).unwrap();
        }
    });
    (port, asked)
}

/// A client for the server on this computer that takes UDP and TCP at these ports, on a
/// system that searches `office.test`.
fn resolver(udp: u16, tcp: u16) -> (ResolverConfig, ResolverOpts) {
    let mut server = NameServerConfig::udp_and_tcp("127.0.0.1".parse().unwrap());
    for connection in &mut server.connections {
        let over_tcp = matches!(connection.protocol, ProtocolConfig::Tcp);
        connection.port = if over_tcp { tcp } else { udp };
    }
    let search = vec![Name::from_ascii("office.test.").unwrap()];
    let config = ResolverConfig::from_parts(None, search, vec![server]);
    let mut options = ResolverOpts::default();
    options.timeout = Duration::from_millis(300);
    options.attempts = 1;
    (config, options)
}

/// The clients of a system whose DNS server is at `port`.
fn client(port: u16) -> Option<Clients> {
    let (config, options) = resolver(port, port);
    Clients::new(&config, &options, Arc::new(|_| None))
}

fn ask(port: u16, names: &[&str]) -> Vec<Answer<Vec<u8>>> {
    let asked: Vec<_> = names.iter().map(|name| (RecordType::CAA, *name)).collect();
    run(
        &asked,
        || client(port),
        |data| match data {
            RData::CAA(record) => Some(record.value.clone()),
            _ => None,
        },
    )
}

/// The answer to one question about records read as bytes.
fn read(port: u16, kind: RecordType, name: &str) -> Answer<Vec<u8>> {
    run(&[(kind, name)], || client(port), bytes).remove(0)
}

#[test]
fn each_name_gets_its_own_answer_and_only_that_name_is_asked() {
    let (port, asked) = server();
    let started = Instant::now();
    let answers = ask(
        port,
        &[
            "shop.test",
            "alias.test",
            "empty.test",
            "gone.test",
            "broken.test",
            "silent.test",
            "not a name \u{17c}",
        ],
    );
    let found = || Answer::Records(vec![b"ca.test".to_vec()]);
    assert_eq!(
        answers,
        [
            found(),
            found(),
            Answer::Empty,
            Answer::Empty,
            Answer::Unknown,
            Answer::Unknown,
            Answer::Unknown,
        ]
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    let asked = asked.lock().unwrap();
    assert!(asked.iter().any(|name| name == "gone.test."));
    assert!(
        asked.iter().all(|name| !name.contains("office")),
        "{asked:?}"
    );
}

#[test]
fn the_strings_of_one_text_record_are_joined_without_a_space() {
    let (port, _) = server();
    let expected = vec![b"v=spf1 ip4:192.0.2.10 -all".to_vec(), b"other".to_vec()];
    let found = read(port, RecordType::TXT, "mail.test");
    assert_eq!(found, Answer::Records(expected));
}

#[test]
fn a_mail_server_is_its_name_and_a_key_record_its_bytes() {
    let (port, _) = server();
    let servers = vec![b"Mail.shop.test".to_vec(), Vec::new()];
    let found = read(port, RecordType::MX, "servers.test");
    assert_eq!(found, Answer::Records(servers));
    let found = read(port, RecordType::DS, "signed.test");
    let signed = vec![vec![0x30, 0x39, 13, 2, 0xab]];
    assert_eq!(found, Answer::Records(signed));
    // Nothing of another kind passes for an answer.
    let found = read(port, RecordType::MX, "mail.test");
    assert_eq!(found, Answer::Empty);
}

/// Large domains have more TXT records than one UDP answer holds.
#[test]
fn an_answer_too_large_for_udp_is_asked_for_again_over_tcp() {
    let (port, asked) = server();
    let found = read(port, RecordType::TXT, "large.test");
    let expected = (0..40).filter_map(|number| bytes(&large(number))).collect();
    assert_eq!(found, Answer::Records(expected));
    let asked = asked.lock().unwrap();
    assert!(asked.len() > 1);
    assert!(asked.iter().all(|name| name == "large.test."), "{asked:?}");
}

/// Many home routers cut a long answer and never answer over TCP.
#[test]
fn a_long_answer_a_router_cannot_give_comes_from_the_servers_of_the_domain() {
    let (port, _) = server();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let contacted = Arc::new(Mutex::new(Vec::new()));
    let ask = |name: &str| {
        let seen = Arc::clone(&contacted);
        let clients = || {
            let (config, options) = resolver(port, silent_port);
            let direct = move |servers: &[Ipv4Addr]| {
                seen.lock().unwrap().extend_from_slice(servers);
                let (config, options) = resolver(port, port);
                TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
                    .with_options(options)
                    .build()
                    .ok()
            };
            Clients::new(&config, &options, Arc::new(direct))
        };
        run(&[(RecordType::TXT, name)], clients, bytes).remove(0)
    };
    let long = (0..40).filter_map(|number| bytes(&large(number))).collect();
    assert_eq!(ask("_mail.long.test"), Answer::Records(long));
    // Only the server on the internet, not those that point into a home network.
    let expected = Ipv4Addr::new(198, 41, 0, 4);
    assert_eq!(*contacted.lock().unwrap(), [expected]);
    assert_eq!(ask("_mail.home.test"), Answer::Unknown);
    assert_eq!(contacted.lock().unwrap().len(), 1);
}

#[test]
fn a_system_without_readable_servers_leaves_every_answer_unknown() {
    let asked = [(RecordType::CAA, "shop.test"), (RecordType::TXT, "test")];
    let answers: Vec<Answer<CaaRecord>> = run(&asked, || None, |_| None);
    assert_eq!(answers, [Answer::Unknown, Answer::Unknown]);
}
