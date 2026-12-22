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
use std::time::Duration;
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
    run(names, system_resolver, RecordType::CAA, |data| match data {
        RData::CAA(record) => Some(CaaRecord {
            critical: record.issuer_critical,
            tag: record.tag.clone(),
            value: record.value.clone(),
        }),
        _ => None,
    })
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
    names: &[String],
    resolver: impl FnOnce() -> Option<TokioResolver>,
    kind: RecordType,
    pick: fn(&RData) -> Option<T>,
) -> Vec<Answer<T>> {
    let mut answers: Vec<_> = names.iter().map(|_| Answer::Unknown).collect();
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
        for (index, name) in names.iter().enumerate() {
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
    use super::{Answer, CaaRecord, RecordType, run};
    use hickory_resolver::{
        TokioResolver,
        config::{ConnectionConfig, NameServerConfig, ResolverConfig},
        net::runtime::TokioRuntimeProvider,
        proto::{
            op::{Message, ResponseCode},
            rr::{
                Name, RData, Record,
                rdata::{CAA, CNAME},
            },
        },
    };
    use std::{
        net::UdpSocket,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    fn issue(value: &str) -> CAA {
        let mut record = CAA::new_issue(false, None, Vec::new());
        record.value = value.as_bytes().to_vec();
        record
    }

    /// The records of `name`, or a code that says why there are none.
    fn zone(name: &str) -> Result<Vec<RData>, ResponseCode> {
        match name {
            "shop.test." => Ok(vec![RData::CAA(issue("ca.test"))]),
            "alias.test." => Ok(vec![
                RData::CNAME(CNAME(Name::from_ascii("shop.test.").unwrap())),
                RData::CAA(issue("ca.test")),
            ]),
            "empty.test." => Ok(Vec::new()),
            "broken.test." => Err(ResponseCode::ServFail),
            _ => Err(ResponseCode::NXDomain),
        }
    }

    /// A DNS server on this computer. It keeps the names it was asked for and never
    /// answers for `silent.test`.
    fn server() -> (u16, Arc<Mutex<Vec<String>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        std::thread::spawn(move || {
            let mut buffer = [0; 2048];
            while let Ok((read, from)) = socket.recv_from(&mut buffer) {
                let question = Message::from_vec(&buffer[..read]).unwrap();
                let query = question.queries[0].clone();
                let name = query.name().to_ascii();
                seen.lock().unwrap().push(name.clone());
                if name == "silent.test." {
                    continue;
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
                let _ = socket.send_to(&answer.to_vec().unwrap(), from);
            }
        });
        (port, asked)
    }

    /// A client for the server at `port`, on a system that searches `office.test`.
    fn client(port: u16) -> Option<TokioResolver> {
        let mut connection = ConnectionConfig::udp();
        connection.port = port;
        let mut server = NameServerConfig::udp("127.0.0.1".parse().unwrap());
        server.connections = vec![connection];
        let search = vec![Name::from_ascii("office.test.").unwrap()];
        let config = ResolverConfig::from_parts(None, search, vec![server]);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().timeout = Duration::from_millis(300);
        builder.options_mut().attempts = 1;
        builder.build().ok()
    }

    fn ask(port: u16, names: &[&str]) -> Vec<Answer<Vec<u8>>> {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        run(
            &names,
            || client(port),
            RecordType::CAA,
            |data| match data {
                RData::CAA(record) => Some(record.value.clone()),
                _ => None,
            },
        )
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
    fn a_system_without_readable_servers_leaves_every_answer_unknown() {
        let names = ["shop.test".to_owned(), "test".to_owned()];
        let answers: Vec<Answer<CaaRecord>> = run(&names, || None, RecordType::CAA, |_| None);
        assert_eq!(answers, [Answer::Unknown, Answer::Unknown]);
    }
}
