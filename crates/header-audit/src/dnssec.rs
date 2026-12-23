//! Whether the DNS of a domain is signed (DNSSEC, RFC 4034): the domain above it names a
//! key in a DS record, and the domain has that key in a DNSKEY record. Asked once per
//! domain in a scan.
//!
//! The numbers and algorithms of the keys are compared, not the signatures.

use crate::dns::{self, Answer, Ask, Kind};
use crate::domain_name::{self, Registered, is_saved_name, levels};
use crate::text::Language;
use reqwest::Url;
use serde::{Deserialize, Serialize};

/// Key numbers a report keeps from one place.
const MAX_KEYS: usize = 10;
/// An algorithm nobody checks any more (RFC 8624 section 3.1), whose keys are numbered in
/// another way.
const RSA_MD5: u8 = 1;
/// The flag of a key that signs a domain (RFC 4034 section 2.1.1).
const ZONE_KEY: u16 = 0x0100;

type Rows = Vec<(&'static str, String)>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Dnssec {
    /// The registered domain, or the host when nothing was asked about it.
    pub domain: String,
    pub end: DnssecEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum DnssecEnd {
    Asked {
        /// The numbers of the keys the domain above names, sorted. None without an answer.
        parent: Option<Vec<u16>>,
        /// The numbers of the keys of the domain, sorted. None without an answer.
        own: Option<Vec<u16>>,
        /// How the named keys that are there sign, by their IANA numbers. Empty when the
        /// domain has none of them, or when one of the two did not answer.
        algorithms: Vec<u8>,
    },
    /// An unsigned site under a name many sites share, such as github.io.
    Shared { suffix: String },
    // Empty braces, not a unit variant: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// An IP address or a private name, so nothing was asked.
    NotPublic {},
}

/// A key as both records name it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    number: u16,
    algorithm: u8,
}

/// Asks for the keys of the domain of `origin`.
pub(crate) fn probe(origin: &Url) -> Dnssec {
    look_up(origin, &mut dns::records)
}

/// [`probe`] with any way to ask, so it can run without a network.
pub(crate) fn look_up(origin: &Url, ask: &mut Ask) -> Dnssec {
    let host = domain_name::host(origin);
    if !domain_name::is_public(origin) {
        return Dnssec {
            domain: host,
            end: DnssecEnd::NotPublic {},
        };
    }
    let Registered {
        domain,
        shared_suffix,
    } = domain_name::registered(&host);
    let mut answers =
        ask(&[(Kind::Ds, domain.clone()), (Kind::Dnskey, domain.clone())]).into_iter();
    let mut next = |read| keys(answers.next().unwrap_or(Answer::Unknown), read);
    let (parent, own) = (next(named_key), next(zone_key));
    let nothing = |keys: &Option<Vec<Key>>| keys.as_ref().is_some_and(Vec::is_empty);
    let end = match shared_suffix {
        Some(suffix) if nothing(&parent) && nothing(&own) => DnssecEnd::Shared { suffix },
        _ => DnssecEnd::Asked {
            algorithms: match (&parent, &own) {
                (Some(parent), Some(own)) => algorithms(parent, own),
                _ => Vec::new(),
            },
            parent: parent.map(numbers),
            own: own.map(numbers),
        },
    };
    Dnssec { domain, end }
}

fn keys(answer: Answer<Vec<u8>>, read: fn(&[u8]) -> Option<Key>) -> Option<Vec<Key>> {
    match answer {
        Answer::Unknown => None,
        Answer::Empty => Some(Vec::new()),
        Answer::Records(records) => {
            let keys = records.iter().filter_map(|record| read(record));
            Some(keys.filter(|key| key.algorithm != RSA_MD5).collect())
        }
    }
}

/// What the registry calls an algorithm.
/// https://www.iana.org/assignments/dns-sec-alg-numbers/
fn algorithm_name(number: u8, language: Language) -> String {
    let key = match number {
        3 => "dnssec.algorithm3",
        5 => "dnssec.algorithm5",
        6 => "dnssec.algorithm6",
        7 => "dnssec.algorithm7",
        8 => "dnssec.algorithm8",
        10 => "dnssec.algorithm10",
        12 => "dnssec.algorithm12",
        13 => "dnssec.algorithm13",
        14 => "dnssec.algorithm14",
        15 => "dnssec.algorithm15",
        16 => "dnssec.algorithm16",
        _ => {
            let number = number.to_string();
            return language
                .text("dnssec.algorithmOther")
                .replace("{number}", &number);
        }
    };
    language.text(key).to_owned()
}

fn algorithms(parent: &[Key], own: &[Key]) -> Vec<u8> {
    let there = parent.iter().filter(|key| own.contains(key));
    let mut algorithms: Vec<_> = there.map(|key| key.algorithm).collect();
    algorithms.sort_unstable();
    algorithms.dedup();
    algorithms.truncate(MAX_KEYS);
    algorithms
}

fn numbers(keys: Vec<Key>) -> Vec<u16> {
    let mut numbers: Vec<_> = keys.into_iter().map(|key| key.number).collect();
    numbers.sort_unstable();
    numbers.dedup();
    numbers.truncate(MAX_KEYS);
    numbers
}

/// The key a DS record names: its number, its algorithm and a digest (section 5.1).
fn named_key(record: &[u8]) -> Option<Key> {
    match record {
        [high, low, algorithm, _, _, ..] => Some(Key {
            number: u16::from_be_bytes([*high, *low]),
            algorithm: *algorithm,
        }),
        _ => None,
    }
}

/// A key a DNSKEY record holds: flags, a protocol that is always 3, the algorithm and the
/// key itself (section 2.1). Only a zone key can be named by a DS record.
fn zone_key(record: &[u8]) -> Option<Key> {
    match record {
        [high, low, 3, algorithm, _, ..] if u16::from_be_bytes([*high, *low]) & ZONE_KEY != 0 => {
            Some(Key {
                number: key_number(record),
                algorithm: *algorithm,
            })
        }
        _ => None,
    }
}

/// The key tag of RFC 4034 appendix B: the sum of the record read as 16-bit numbers.
fn key_number(record: &[u8]) -> u16 {
    let sum: u32 = record
        .chunks(2)
        .map(|pair| {
            let low = pair.get(1).copied().unwrap_or(0);
            u32::from(u16::from_be_bytes([pair[0], low]))
        })
        .sum();
    // The carries go back in once, and what this one carries is dropped.
    let folded = sum + (sum >> 16);
    u16::try_from(folded & 0xFFFF).unwrap_or(u16::MAX)
}

impl Dnssec {
    pub(crate) fn display_rows(&self, language: Language) -> Rows {
        let domain = ("dnssec.domain", self.domain.clone());
        match &self.end {
            DnssecEnd::Asked {
                parent,
                own,
                algorithms,
            } => {
                let list = |keys: &Option<Vec<u16>>| match keys.as_deref() {
                    None => language.text("dnssec.notRead").to_owned(),
                    Some([]) => language.text("dnssec.none").to_owned(),
                    Some(keys) => {
                        let keys: Vec<_> = keys.iter().map(u16::to_string).collect();
                        keys.join(", ")
                    }
                };
                let mut rows = vec![
                    domain,
                    ("dnssec.parent", list(parent)),
                    ("dnssec.own", list(own)),
                ];
                if !algorithms.is_empty() {
                    let names = algorithms
                        .iter()
                        .map(|number| algorithm_name(*number, language));
                    let names: Vec<_> = names.collect();
                    rows.push(("dnssec.algorithms", names.join(", ")));
                }
                rows
            }
            DnssecEnd::Shared { suffix } => vec![domain, ("dnssec.suffix", suffix.clone())],
            DnssecEnd::NotPublic {} => Vec::new(),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        let sorted = |keys: &Option<Vec<u16>>| {
            keys.as_ref().is_none_or(|keys| {
                keys.len() <= MAX_KEYS && keys.windows(2).all(|pair| pair[0] < pair[1])
            })
        };
        let some = |keys: &Option<Vec<u16>>| keys.as_ref().is_some_and(|keys| !keys.is_empty());
        is_saved_name(&self.domain)
            && match &self.end {
                DnssecEnd::Asked {
                    parent,
                    own,
                    algorithms,
                } => {
                    sorted(parent)
                        && sorted(own)
                        && algorithms.len() <= MAX_KEYS
                        && algorithms.windows(2).all(|pair| pair[0] < pair[1])
                        && (algorithms.is_empty() || some(parent) && some(own))
                }
                DnssecEnd::Shared { suffix } => levels(&self.domain)[1..].contains(suffix),
                DnssecEnd::NotPublic {} => true,
            }
    }
}

#[cfg(test)]
mod tests;
