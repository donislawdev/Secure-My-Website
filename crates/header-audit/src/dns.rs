//! Questions to the DNS servers this computer is set to use.
//!
//! The standard library only looks up the addresses of a host, so other records need a
//! DNS client. A name is asked exactly as it is written: the hosts file and the search
//! domains of the system play no part. The questions are not encrypted.

use hickory_resolver::{
    TokioResolver,
    config::{ResolveHosts, ServerOrderingStrategy},
    proto::rr::{Name, RData, RecordType},
};
use std::{net::Ipv6Addr, time::Duration};
use tokio::{task::JoinSet, time::timeout};

/// Time one server gets to answer once.
const SERVER_TIME: Duration = Duration::from_secs(2);
/// Time for the answer to one question, from any server. The questions of one call run
/// side by side, so it is also the time a call can take.
const QUESTION_TIME: Duration = Duration::from_secs(8);

/// What the servers said about one kind of record of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer<T> {
    Records(Vec<T>),
    /// There is no such record, or no such name.
    Empty,
    /// No server answered, or none could tell.
    Unknown,
}

/// One CAA record as it is in the DNS (RFC 8659 section 4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CaaRecord {
    pub(crate) critical: bool,
    pub(crate) tag: String,
    pub(crate) value: Vec<u8>,
}

/// The CAA records of each name, in the order of `names`.
pub(crate) fn caa(names: &[String]) -> Vec<Answer<CaaRecord>> {
    run(
        &of_kind(RecordType::CAA, names),
        system_resolver,
        |data| match data {
            RData::CAA(record) => Some(CaaRecord {
                critical: record.issuer_critical,
                tag: record.tag.clone(),
                value: record.value.clone(),
            }),
            _ => None,
        },
    )
}

/// The TXT records of each name, in the order of `names`.
pub(crate) fn txt(names: &[String]) -> Vec<Answer<Vec<u8>>> {
    run(&of_kind(RecordType::TXT, names), system_resolver, bytes)
}

/// The IPv6 addresses of `host`.
pub(crate) fn ipv6(host: &str) -> Answer<Ipv6Addr> {
    let names = [host.to_owned()];
    let questions = of_kind(RecordType::AAAA, &names);
    let answers = run(&questions, system_resolver, |data| match data {
        RData::AAAA(address) => Some(address.0),
        _ => None,
    });
    answers.into_iter().next().unwrap_or(Answer::Unknown)
}

/// A way to ask for several records at once, an answer for each question in its place.
pub(crate) type Ask<'a> = dyn FnMut(&[(Kind, String)]) -> Vec<Answer<Vec<u8>>> + 'a;

/// A kind of record whose data a check reads itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The text. One made of several strings is one text (RFC 7208 section 3.3).
    Txt,
    /// The name of a mail server without the dot at its end. The null MX of RFC 7505
    /// leaves no name.
    Mx,
    /// The bytes of a DS record (RFC 4034 section 5.1).
    Ds,
    /// The bytes of a DNSKEY record (RFC 4034 section 2.1).
    Dnskey,
}

/// The records each question asks for, in the order of the questions.
pub(crate) fn records(questions: &[(Kind, String)]) -> Vec<Answer<Vec<u8>>> {
    let questions: Vec<_> = questions
        .iter()
        .map(|(kind, name)| {
            let kind = match kind {
                Kind::Txt => RecordType::TXT,
                Kind::Mx => RecordType::MX,
                Kind::Ds => RecordType::DS,
                Kind::Dnskey => RecordType::DNSKEY,
            };
            (kind, name.as_str())
        })
        .collect();
    run(&questions, system_resolver, bytes)
}

/// The data of the records in [`Kind`].
fn bytes(data: &RData) -> Option<Vec<u8>> {
    match data {
        RData::TXT(record) => Some(record.txt_data.concat()),
        RData::MX(record) => {
            let server = record.exchange.to_ascii();
            Some(server.trim_end_matches('.').as_bytes().to_vec())
        }
        // The client reads these two only when it is built to check signatures.
        RData::Unknown {
            code: RecordType::DS | RecordType::DNSKEY,
            rdata,
        } => Some(rdata.anything.clone()),
        _ => None,
    }
}

fn of_kind(kind: RecordType, names: &[String]) -> Vec<(RecordType, &str)> {
    names.iter().map(|name| (kind, name.as_str())).collect()
}

/// A client for the servers of the system, or none when they cannot be read.
fn system_resolver() -> Option<TokioResolver> {
    let mut builder = TokioResolver::builder_tokio().ok()?;
    let options = builder.options_mut();
    options.timeout = SERVER_TIME;
    options.attempts = 2;
    options.use_hosts_file = ResolveHosts::Never;
    options.server_ordering_strategy = ServerOrderingStrategy::UserProvidedOrder;
    // A port chosen by the program can make the Windows firewall ask the user.
    options.os_port_selection = true;
    builder.build().ok()
}

fn run<T: Send + 'static>(
    asked: &[(RecordType, &str)],
    resolver: impl FnOnce() -> Option<TokioResolver>,
    pick: fn(&RData) -> Option<T>,
) -> Vec<Answer<T>> {
    let mut answers: Vec<_> = asked.iter().map(|_| Answer::Unknown).collect();
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return answers;
    };
    runtime.block_on(async {
        let Some(resolver) = resolver() else {
            return;
        };
        let mut questions = JoinSet::new();
        for (index, &(kind, name)) in asked.iter().enumerate() {
            let resolver = resolver.clone();
            let name = absolute(name);
            questions.spawn(async move { (index, ask(&resolver, name, kind, pick).await) });
        }
        while let Some(done) = questions.join_next().await {
            if let Ok((index, answer)) = done {
                answers[index] = answer;
            }
        }
    });
    runtime.shutdown_background();
    answers
}

/// The name as the DNS root sees it. Without this the client would also ask for the name
/// inside the search domains of the system.
fn absolute(name: &str) -> Option<Name> {
    let mut name = Name::from_ascii(name).ok()?;
    name.set_fqdn(true);
    Some(name)
}

async fn ask<T>(
    resolver: &TokioResolver,
    name: Option<Name>,
    kind: RecordType,
    pick: fn(&RData) -> Option<T>,
) -> Answer<T> {
    let Some(name) = name else {
        return Answer::Unknown;
    };
    match timeout(QUESTION_TIME, resolver.lookup(name, kind)).await {
        // An alias comes with the records of the name it points to, or alone.
        Ok(Ok(found)) => {
            let records: Vec<T> = found
                .answers()
                .iter()
                .filter(|record| record.record_type() == kind)
                .filter_map(|record| pick(&record.data))
                .collect();
            if records.is_empty() {
                Answer::Empty
            } else {
                Answer::Records(records)
            }
        }
        Ok(Err(error)) if error.is_no_records_found() => Answer::Empty,
        Ok(Err(_)) | Err(_) => Answer::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{Answer, CaaRecord, RecordType, bytes, run};
    use hickory_resolver::{
        TokioResolver,
        config::{NameServerConfig, ResolverConfig},
        net::runtime::TokioRuntimeProvider,
        proto::{
            op::{Message, ResponseCode},
            rr::{
                Name, RData, Record,
                rdata::{CAA, CNAME, MX, NULL, TXT},
            },
        },
    };
    use std::{
        io::{Read, Write},
        net::{TcpListener, UdpSocket},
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
            "large.test." => Ok((0..40).map(large).collect()),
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
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tcp = TcpListener::bind(udp.local_addr().unwrap());
            tcp.ok().map(|tcp| (udp, tcp))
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

    /// A client for the server at `port`, on a system that searches `office.test`.
    fn client(port: u16) -> Option<TokioResolver> {
        let mut server = NameServerConfig::udp_and_tcp("127.0.0.1".parse().unwrap());
        for connection in &mut server.connections {
            connection.port = port;
        }
        let search = vec![Name::from_ascii("office.test.").unwrap()];
        let config = ResolverConfig::from_parts(None, search, vec![server]);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().timeout = Duration::from_millis(300);
        builder.options_mut().attempts = 1;
        builder.build().ok()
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
        assert_eq!(*asked.lock().unwrap(), ["large.test.", "large.test."]);
    }

    #[test]
    fn a_system_without_readable_servers_leaves_every_answer_unknown() {
        let asked = [(RecordType::CAA, "shop.test"), (RecordType::TXT, "test")];
        let answers: Vec<Answer<CaaRecord>> = run(&asked, || None, |_| None);
        assert_eq!(answers, [Answer::Unknown, Answer::Unknown]);
    }
}
