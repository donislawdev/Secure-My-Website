//! Questions to the DNS servers this computer is set to use.
//!
//! The standard library only looks up the addresses of a host, so other records need a
//! DNS client. A name is asked exactly as it is written: the hosts file and the search
//! domains of the system play no part. The questions are not encrypted. A long answer
//! those servers cannot give comes from the DNS servers of the domain (`own_servers`).

mod client;
mod own_servers;

use client::Clients;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::{net::Ipv6Addr, time::Duration};
use tokio::{task::JoinSet, time::timeout};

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
        Clients::of_the_system,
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
    run(
        &of_kind(RecordType::TXT, names),
        Clients::of_the_system,
        bytes,
    )
}

/// The IPv6 addresses of `host`.
pub(crate) fn ipv6(host: &str) -> Answer<Ipv6Addr> {
    let names = [host.to_owned()];
    let questions = of_kind(RecordType::AAAA, &names);
    let answers = run(&questions, Clients::of_the_system, |data| match data {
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
    run(&questions, Clients::of_the_system, bytes)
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

fn run<T: Send + 'static>(
    asked: &[(RecordType, &str)],
    clients: impl FnOnce() -> Option<Clients>,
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
        let Some(clients) = clients() else {
            return;
        };
        let mut questions = JoinSet::new();
        for (index, &(kind, name)) in asked.iter().enumerate() {
            let clients = clients.clone();
            let name = absolute(name);
            questions.spawn(async move { (index, ask(&clients, name, kind, pick).await) });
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

async fn ask<T: Send + 'static>(
    clients: &Clients,
    name: Option<Name>,
    kind: RecordType,
    pick: fn(&RData) -> Option<T>,
) -> Answer<T> {
    let Some(name) = name else {
        return Answer::Unknown;
    };
    timeout(QUESTION_TIME, clients.ask(name, kind, pick))
        .await
        .unwrap_or(Answer::Unknown)
}

#[cfg(test)]
mod tests;
