//! A long answer straight from the DNS servers of the domain it is about, over TCP.
//!
//! They hear the question of every DNS server that looks the domain up, so nobody new
//! learns which site is checked. Whoever runs the domain chooses their addresses, so only
//! addresses on the internet are asked, never this computer or its own network.

use super::{Answer, client::Clients};
use crate::internet;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::net::Ipv4Addr;

/// Servers asked for one answer.
const MAX_SERVERS: usize = 3;

/// The records, or [`Answer::Unknown`]. Nothing found proves nothing here, because the
/// cut answer that led here says that there are records.
pub(super) async fn ask<T>(
    clients: &Clients,
    name: Name,
    kind: RecordType,
    pick: fn(&RData) -> Option<T>,
) -> Answer<T> {
    let servers = addresses(clients, name.clone()).await;
    if servers.is_empty() {
        return Answer::Unknown;
    }
    let Some(client) = (clients.direct)(&servers) else {
        return Answer::Unknown;
    };
    match super::client::read(client.lookup(name, kind).await, kind, pick) {
        records @ Answer::Records(_) => records,
        Answer::Empty | Answer::Unknown => Answer::Unknown,
    }
}

/// Where the servers of the domain that holds `name` are, by the DNS servers of the system.
async fn addresses(clients: &Clients, name: Name) -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    for server in names(clients, name).await {
        if found.len() == MAX_SERVERS {
            break;
        }
        if let Ok(answer) = clients.short.lookup(server, RecordType::A).await {
            let address = answer
                .answers()
                .iter()
                .find_map(|record| match record.data {
                    RData::A(address) if internet::holds_v4(&address.0) => Some(address.0),
                    _ => None,
                });
            found.extend(address);
        }
    }
    found
}

/// The names of the servers of the nearest domain above `name` that has its own. A name
/// of one label, such as com, is not asked about.
async fn names(clients: &Clients, mut name: Name) -> Vec<Name> {
    while name.num_labels() > 1 {
        if let Ok(answer) = clients.short.lookup(name.clone(), RecordType::NS).await {
            let servers: Vec<_> = answer
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::NS(server) => Some(server.0.clone()),
                    _ => None,
                })
                .take(2 * MAX_SERVERS)
                .collect();
            if !servers.is_empty() {
                return servers;
            }
        }
        name = name.base_name();
    }
    Vec::new()
}
