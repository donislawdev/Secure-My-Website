//! Whether the site can be reached over IPv6: the addresses its DNS gives, and whether
//! the port of the site accepts a connection at one of them. Asked once per host and port
//! in a scan.
//!
//! The connection is opened and closed, and nothing is sent over it. It is tried only
//! when this computer has an IPv6 address of the internet itself, so a network without
//! IPv6 is never taken for a problem of the site.

use crate::dns::{self, Answer};
use crate::domain_name::{self, is_saved_name};
use crate::saved::{self, all_or_the_most};
use crate::text::Language;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    time::Duration,
};

/// The addresses a report keeps.
const MAX_ADDRESSES: usize = 5;
/// The addresses a connection is tried to, and the time each one gets. With the 8 seconds
/// of the question to the DNS, the check stops within the 15 seconds every other part of
/// a scan has.
const MAX_CONNECTIONS: usize = 2;
const CONNECTION_TIME: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ipv6 {
    pub host: String,
    pub end: Ipv6End,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum Ipv6End {
    Found {
        /// At most [`MAX_ADDRESSES`], those nobody can reach from the internet first.
        addresses: Vec<Ipv6Addr>,
        count: u32,
        connection: Connection,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// The DNS gives no IPv6 address.
    Missing {},
    NoAnswer {},
    /// An IP address or a private name, so nothing was asked.
    NotPublic {},
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Connection {
    Accepted,
    /// No address accepted one in time.
    Failed,
    /// This computer has no IPv6, or no address is on the internet.
    NotTried,
}

/// The name and port the answer of [`probe`] is about, so a scan asks once for each.
pub(crate) fn asked_about(origin: &Url) -> String {
    let port = origin.port_or_known_default().unwrap_or_default();
    format!("{}:{port}", domain_name::host(origin))
}

/// Asks for the IPv6 addresses of the host of `origin`, and tries to connect to one.
pub(crate) fn probe(origin: &Url) -> Ipv6 {
    let port = origin.port_or_known_default().unwrap_or_default();
    look_up(origin, dns::ipv6, |addresses| connect(addresses, port))
}

/// [`probe`] with any way to ask and to connect, so it can run without a network.
pub(crate) fn look_up(
    origin: &Url,
    ask: impl FnOnce(&str) -> Answer<Ipv6Addr>,
    connect: impl FnOnce(&[Ipv6Addr]) -> Connection,
) -> Ipv6 {
    let host = domain_name::host(origin);
    if !domain_name::is_public(origin) {
        return Ipv6 {
            host,
            end: Ipv6End::NotPublic {},
        };
    }
    let end = match ask(&host) {
        Answer::Unknown => Ipv6End::NoAnswer {},
        Answer::Empty => Ipv6End::Missing {},
        Answer::Records(mut addresses) => {
            addresses.retain(|address| !made_by_the_network(address));
            // In one order, because a DNS server gives them in any.
            addresses.sort_unstable_by_key(|address| (is_on_the_internet(address), *address));
            addresses.dedup();
            if addresses.is_empty() {
                Ipv6End::Missing {}
            } else {
                let reachable: Vec<_> = addresses
                    .iter()
                    .copied()
                    .filter(is_on_the_internet)
                    .collect();
                let connection = if reachable.is_empty() {
                    Connection::NotTried
                } else {
                    connect(&reachable)
                };
                let count = saved::count(&addresses);
                addresses.truncate(MAX_ADDRESSES);
                Ipv6End::Found {
                    addresses,
                    count,
                    connection,
                }
            }
        }
    };
    Ipv6 { host, end }
}

/// The space given out for the internet (2000::/3) without the addresses set aside for
/// examples (RFC 3849, RFC 9637).
pub(crate) fn is_on_the_internet(address: &Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();
    first & 0xE000 == 0x2000
        && (first, second) != (0x2001, 0x0DB8)
        && !(first == 0x3FFF && second < 0x1000)
}

/// An address a network without IPv4 makes up for a site that has only that (DNS64, RFC
/// 6052). It says nothing about the site.
fn made_by_the_network(address: &Ipv6Addr) -> bool {
    address.segments()[..6] == [0x0064, 0xFF9B, 0, 0, 0, 0]
}

fn connect(addresses: &[Ipv6Addr], port: u16) -> Connection {
    if !addresses.first().is_some_and(|address| has_ipv6(*address)) {
        return Connection::NotTried;
    }
    if accepts(addresses, port) {
        Connection::Accepted
    } else {
        Connection::Failed
    }
}

fn accepts(addresses: &[Ipv6Addr], port: u16) -> bool {
    addresses.iter().take(MAX_CONNECTIONS).any(|address| {
        let target = SocketAddr::from((*address, port));
        TcpStream::connect_timeout(&target, CONNECTION_TIME).is_ok()
    })
}

/// Whether this computer would reach `address` from an IPv6 address of the internet.
/// Connecting a UDP socket only picks the way there, and sends nothing. An address of a
/// private network or of a tunnel through IPv4 (Teredo 2001::/32, 6to4 2002::/16) does not
/// count.
fn has_ipv6(address: Ipv6Addr) -> bool {
    let from = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).and_then(|socket| {
        socket.connect((address, 443))?;
        socket.local_addr()
    });
    match from {
        Ok(SocketAddr::V6(from)) => {
            let [first, second, ..] = from.ip().segments();
            is_on_the_internet(from.ip()) && (first, second) != (0x2001, 0) && first != 0x2002
        }
        _ => false,
    }
}

impl Ipv6 {
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let host = ("ipv6.host", self.host.clone());
        match &self.end {
            Ipv6End::Found {
                addresses,
                count,
                connection,
            } => {
                let shown: Vec<_> = addresses.iter().map(Ipv6Addr::to_string).collect();
                let mut shown = shown.join(", ");
                let more = count - saved::count(addresses);
                if more > 0 {
                    let rest = language.filled("value.andMore", [("count", more.to_string())]);
                    shown = format!("{shown} {rest}");
                }
                let connection = match connection {
                    Connection::Accepted => "ipv6.accepted",
                    Connection::Failed => "ipv6.failed",
                    Connection::NotTried => "ipv6.notTried",
                };
                vec![
                    host,
                    ("ipv6.addresses", shown),
                    ("ipv6.connection", language.text(connection).to_owned()),
                ]
            }
            Ipv6End::Missing {} | Ipv6End::NoAnswer {} => vec![host],
            Ipv6End::NotPublic {} => Vec::new(),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        is_saved_name(&self.host)
            && match &self.end {
                Ipv6End::Found {
                    addresses, count, ..
                } => !addresses.is_empty() && all_or_the_most(addresses, *count, MAX_ADDRESSES),
                Ipv6End::Missing {} | Ipv6End::NoAnswer {} | Ipv6End::NotPublic {} => true,
            }
    }
}

#[cfg(test)]
mod tests;
