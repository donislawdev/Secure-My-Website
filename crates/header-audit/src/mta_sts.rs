//! Whether mail to a domain has to arrive encrypted: MTA-STS (RFC 8461). A record in the
//! DNS says there is a policy, and a file on `mta-sts.<domain>` holds it. Asked once per
//! domain in a scan, with the records of its mail servers and of the reports about failed
//! encryption (RFC 8460).
//!
//! The mail servers themselves are never connected to, so whether they offer encryption
//! stays unknown.

use crate::dns::{self, Answer, Kind};
use crate::domain_name::{self, Registered, is_saved_name, levels};
use crate::saved::{all_or_the_most, count};
use crate::text::{Language, resource_key};
use crate::{AuditError, DEADLINE, client_builder, tls, transport_error, validate_headers};
use reqwest::{Url, header::HeaderMap};
use serde::{Deserialize, Serialize};
use std::io::Read;

/// The largest file senders are told to accept (RFC 8461 section 3.3).
const MAX_FILE_BYTES: usize = 64 * 1024;
/// The mail servers without a place in the policy that a report names.
const MAX_LEFT_OUT: usize = 5;
/// The longest lifetime the standard allows, a year.
const LONGEST: u64 = 31_557_600;
/// A day. The standard expects weeks, and Google asks for a day at least.
const SHORTEST: u64 = 86_400;

type Rows = Vec<(&'static str, String)>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MtaSts {
    /// The registered domain, or the host when nothing was asked about it.
    pub domain: String,
    /// Whether the domain asks for reports about failed encryption, when its DNS said.
    pub reports: Option<bool>,
    pub end: MtaStsEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum MtaStsEnd {
    Policy {
        policy: Policy,
    },
    /// The DNS names a policy, and senders cannot use its file.
    BadFile {
        problem: FileProblem,
    },
    /// Senders skip the record, as if there was none.
    BadRecord {
        problem: RecordProblem,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    Missing {},
    /// The domain names no mail server, so nobody sends mail to it.
    NoMail {},
    NoAnswer {},
    /// A site under a name many sites share, such as github.io.
    Shared {
        suffix: String,
    },
    /// An IP address or a private name, so nothing was asked.
    NotPublic {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    /// How long a sender remembers the policy.
    pub max_age_seconds: u64,
    /// Mail servers of the domain the policy does not name, at most [`MAX_LEFT_OUT`].
    pub left_out: Vec<String>,
    pub left_out_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    /// Senders refuse to deliver without encryption.
    Enforce,
    /// Senders deliver anyway, and report what would have failed.
    Testing,
    /// The policy is switched off.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum FileProblem {
    /// Nothing came back. The key says why.
    Failed {
        key: String,
    },
    /// Not 200. Senders follow no redirect.
    Status {
        status: u16,
    },
    NotText {},
    TooLarge {},
    /// A field that has to be there is missing, or its value cannot be read.
    Field {
        field: Field,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    Version,
    Mode,
    MaxAge,
    Mx,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum RecordProblem {
    Several {
        count: u32,
    },
    /// Without `v=STSv1;` at the start, or without an id of letters and digits.
    Unreadable {},
}

/// Asks for the records and the policy of the domain of `origin`.
pub(crate) fn probe(origin: &Url) -> MtaSts {
    look_up(origin, &mut dns::records, &mut download)
}

/// [`probe`] with any way to ask, so it can run without a network.
pub(crate) fn look_up(
    origin: &Url,
    ask: &mut dyn FnMut(&[(Kind, String)]) -> Vec<Answer<Vec<u8>>>,
    file: &mut dyn FnMut(&str) -> Result<Vec<u8>, FileProblem>,
) -> MtaSts {
    let host = domain_name::host(origin);
    if !domain_name::is_public(origin) {
        return MtaSts {
            domain: host,
            reports: None,
            end: MtaStsEnd::NotPublic {},
        };
    }
    let Registered {
        domain,
        shared_suffix,
    } = domain_name::registered(&host);
    let mut answers = ask(&[
        (Kind::Mx, domain.clone()),
        (Kind::Txt, format!("_mta-sts.{domain}")),
        (Kind::Txt, format!("_smtp._tls.{domain}")),
    ])
    .into_iter();
    let mut next = || answers.next().unwrap_or(Answer::Unknown);
    let (servers, record, reports) = (next(), next(), next());
    let end = match (servers, shared_suffix) {
        (Answer::Unknown, _) => MtaStsEnd::NoAnswer {},
        (Answer::Empty, Some(suffix)) => MtaStsEnd::Shared { suffix },
        (Answer::Empty, None) => MtaStsEnd::NoMail {},
        // One server without a name says that the domain takes no mail (RFC 7505).
        (Answer::Records(servers), _) if servers.iter().all(Vec::is_empty) => MtaStsEnd::NoMail {},
        (Answer::Records(servers), _) => match record {
            Answer::Unknown => MtaStsEnd::NoAnswer {},
            Answer::Empty => MtaStsEnd::Missing {},
            Answer::Records(records) => read_record(&records).unwrap_or_else(|| {
                match file(&domain).and_then(|file| read_file(&file, &names(&servers))) {
                    Ok(policy) => MtaStsEnd::Policy { policy },
                    Err(problem) => MtaStsEnd::BadFile { problem },
                }
            }),
        },
    };
    MtaSts {
        domain,
        reports: asks_for_reports(&reports),
        end,
    }
}

/// The mail servers in one order, because a DNS server gives them in any.
fn names(servers: &[Vec<u8>]) -> Vec<String> {
    let mut names: Vec<_> = servers
        .iter()
        .filter(|server| !server.is_empty())
        .map(|server| String::from_utf8_lossy(server).to_ascii_lowercase())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The result of the TXT records at `_mta-sts`, or none when they say to get the file
/// (RFC 8461 section 3.1).
fn read_record(records: &[Vec<u8>]) -> Option<MtaStsEnd> {
    let policies: Vec<_> = records
        .iter()
        .filter_map(|record| record.strip_prefix(b"v=STSv1;"))
        .collect();
    let problem = match policies.as_slice() {
        // A record for all names of a domain answers here too. One that was meant for
        // this is a mistake, anything else is no record.
        [] if records.iter().any(|record| is_attempt(record)) => RecordProblem::Unreadable {},
        [] => return Some(MtaStsEnd::Missing {}),
        [fields] if has_id(fields) => return None,
        [_] => RecordProblem::Unreadable {},
        several => RecordProblem::Several {
            count: count(several),
        },
    };
    Some(MtaStsEnd::BadRecord { problem })
}

fn is_attempt(record: &[u8]) -> bool {
    let start = record.trim_ascii_start();
    start.len() >= 5 && start[..5].eq_ignore_ascii_case(b"v=STS")
}

/// The first id counts: 1 to 32 letters and digits.
fn has_id(fields: &[u8]) -> bool {
    fields
        .split(|byte| *byte == b';')
        .find_map(|field| field.trim_ascii().strip_prefix(b"id="))
        .is_some_and(|id| (1..=32).contains(&id.len()) && id.iter().all(u8::is_ascii_alphanumeric))
}

/// One record that starts with `v=TLSRPTv1;` and names where reports go (RFC 8460
/// section 3).
fn asks_for_reports(answer: &Answer<Vec<u8>>) -> Option<bool> {
    let records = match answer {
        Answer::Unknown => return None,
        Answer::Empty => return Some(false),
        Answer::Records(records) => records,
    };
    let mut asking = records
        .iter()
        .filter_map(|record| record.strip_prefix(b"v=TLSRPTv1;"));
    let (first, second) = (asking.next(), asking.next());
    Some(second.is_none() && first.is_some_and(names_an_address))
}

fn names_an_address(fields: &[u8]) -> bool {
    fields
        .split(|byte| *byte == b';')
        .filter_map(|field| field.trim_ascii().strip_prefix(b"rua="))
        .any(|addresses| !addresses.trim_ascii().is_empty())
}

/// The address senders get the policy of `domain` from.
fn file_address(domain: &str) -> String {
    format!("https://mta-sts.{domain}/.well-known/mta-sts.txt")
}

fn download(domain: &str) -> Result<Vec<u8>, FileProblem> {
    let failed = |error: AuditError| FileProblem::Failed {
        key: error.key().to_owned(),
    };
    let address = Url::parse(&file_address(domain)).map_err(|_| failed(AuditError::InvalidUrl))?;
    fetch(address).unwrap_or_else(|error| Err(failed(error)))
}

/// One GET, as a mail server sends it: no redirect is followed. From any address, so
/// tests can use a local port.
fn fetch(address: Url) -> Result<Result<Vec<u8>, FileProblem>, AuditError> {
    let response = client_builder(tls::config()?)
        .build()
        .map_err(transport_error)?
        .get(address)
        .timeout(DEADLINE)
        .header("accept", "text/plain")
        .send()
        .map_err(transport_error)?;
    validate_headers(response.headers())?;
    let status = response.status().as_u16();
    if status != 200 {
        return Ok(Err(FileProblem::Status { status }));
    }
    if !may_be_text(response.headers()) {
        return Ok(Err(FileProblem::NotText {}));
    }
    let mut file = Vec::new();
    response
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut file)
        .map_err(|_| AuditError::Timeout)?;
    Ok(if file.len() > MAX_FILE_BYTES {
        Err(FileProblem::TooLarge {})
    } else {
        Ok(file)
    })
}

/// Senders should refuse another type. Nothing is said about a missing one.
fn may_be_text(headers: &HeaderMap) -> bool {
    headers.get("content-type").is_none_or(|value| {
        let kind = value.as_bytes().split(|byte| *byte == b';').next();
        kind.is_some_and(|kind| kind.trim_ascii().eq_ignore_ascii_case(b"text/plain"))
    })
}

/// The policy in `file` for a domain with these mail servers (RFC 8461 section 3.2). The
/// first of repeated fields counts, except for `mx`, and unknown ones are skipped.
pub(crate) fn read_file(file: &[u8], servers: &[String]) -> Result<Policy, FileProblem> {
    let fields: Vec<_> = file
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let colon = line.iter().position(|byte| *byte == b':')?;
            Some((&line[..colon], line[colon + 1..].trim_ascii()))
        })
        .collect();
    let values = |name: &'static [u8]| {
        let named = fields.iter().filter(move |(field, _)| *field == name);
        named.map(|(_, value)| *value)
    };
    let wrong = |field| FileProblem::Field { field };
    if values(b"version").next() != Some(b"STSv1") {
        return Err(wrong(Field::Version));
    }
    let mode = match values(b"mode").next() {
        Some(b"enforce") => Mode::Enforce,
        Some(b"testing") => Mode::Testing,
        Some(b"none") => Mode::None,
        _ => return Err(wrong(Field::Mode)),
    };
    let max_age_seconds = values(b"max_age")
        .next()
        .and_then(seconds)
        .ok_or(wrong(Field::MaxAge))?;
    let patterns: Vec<_> = values(b"mx").map(String::from_utf8_lossy).collect();
    if patterns.is_empty() && mode != Mode::None {
        return Err(wrong(Field::Mx));
    }
    let left_out: Vec<_> = servers
        .iter()
        .filter(|server| mode != Mode::None && !patterns.iter().any(|one| covers(one, server)))
        .collect();
    Ok(Policy {
        mode,
        max_age_seconds,
        left_out_count: count(&left_out),
        left_out: left_out
            .into_iter()
            .take(MAX_LEFT_OUT)
            .map(|server| crate::mail::shown(server, domain_name::MAX_NAME_BYTES))
            .collect(),
    })
}

/// One to ten digits.
fn seconds(value: &[u8]) -> Option<u64> {
    let digits = (1..=10).contains(&value.len()) && value.iter().all(u8::is_ascii_digit);
    digits.then(|| std::str::from_utf8(value).ok()?.parse().ok())?
}

/// A star stands for exactly one part of a name, the first (RFC 8461 section 4.1).
fn covers(pattern: &str, server: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(parent) => server
            .split_once('.')
            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(parent)),
        None => server.eq_ignore_ascii_case(pattern),
    }
}

impl Policy {
    /// Senders remember the policy for a time they accept.
    pub(crate) const fn lasts(&self) -> bool {
        self.max_age_seconds >= SHORTEST && self.max_age_seconds <= LONGEST
    }

    fn rows(&self, language: Language) -> Rows {
        let mode = match self.mode {
            Mode::Enforce => "mtaSts.enforce",
            Mode::Testing => "mtaSts.testing",
            Mode::None => "mtaSts.none",
        };
        let lifetime = [
            ("seconds", self.max_age_seconds.to_string()),
            ("days", (self.max_age_seconds / SHORTEST).to_string()),
        ];
        let mut rows = vec![
            ("mtaSts.mode", language.text(mode).to_owned()),
            (
                "mtaSts.lifetime",
                language.filled("mtaSts.lifetimeValue", lifetime),
            ),
        ];
        if self.left_out_count > 0 {
            let mut names = self.left_out.join(", ");
            let more = self.left_out_count - count(&self.left_out);
            if more > 0 {
                names.push(' ');
                names.push_str(&language.filled("value.andMore", [("count", more.to_string())]));
            }
            rows.push(("mtaSts.leftOut", names));
        }
        rows
    }

    fn valid(&self) -> bool {
        self.max_age_seconds <= 9_999_999_999
            && all_or_the_most(&self.left_out, self.left_out_count, MAX_LEFT_OUT)
            && (self.mode != Mode::None || self.left_out_count == 0)
            && self.left_out.iter().all(|server| is_saved_name(server))
    }
}

impl FileProblem {
    fn text(&self, language: Language) -> String {
        match self {
            Self::Failed { key } => language.text(key).to_owned(),
            Self::Status { status } => {
                language.filled("mtaSts.fileStatus", [("status", status.to_string())])
            }
            Self::NotText {} => language.text("mtaSts.fileNotText").to_owned(),
            Self::TooLarge {} => language.text("mtaSts.fileTooLarge").to_owned(),
            Self::Field { field } => {
                let name = match field {
                    Field::Version => "version",
                    Field::Mode => "mode",
                    Field::MaxAge => "max_age",
                    Field::Mx => "mx",
                };
                language.filled("mtaSts.fileField", [("field", name.to_owned())])
            }
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::Failed { key } => resource_key(key, "error.").is_some(),
            Self::Status { status } => (100..=599).contains(status) && *status != 200,
            Self::NotText {} | Self::TooLarge {} | Self::Field { .. } => true,
        }
    }
}

impl MtaSts {
    pub(crate) fn display_rows(&self, language: Language) -> Rows {
        let mut rows = vec![("mail.domain", self.domain.clone())];
        match &self.end {
            MtaStsEnd::Policy { policy } => {
                rows.push(("mtaSts.file", file_address(&self.domain)));
                rows.extend(policy.rows(language));
            }
            MtaStsEnd::BadFile { problem } => {
                rows.push(("mtaSts.file", file_address(&self.domain)));
                rows.push(("mtaSts.problem", problem.text(language)));
            }
            MtaStsEnd::BadRecord { problem } => {
                let text = match problem {
                    RecordProblem::Several { count } => {
                        language.filled("mtaSts.several", [("count", count.to_string())])
                    }
                    RecordProblem::Unreadable {} => language.text("mtaSts.unreadable").to_owned(),
                };
                rows.push(("mtaSts.problem", text));
            }
            MtaStsEnd::Missing {} => {}
            MtaStsEnd::Shared { suffix } => {
                return vec![rows.remove(0), ("mail.suffix", suffix.clone())];
            }
            MtaStsEnd::NoMail {} | MtaStsEnd::NoAnswer {} => return rows,
            MtaStsEnd::NotPublic {} => return Vec::new(),
        }
        if let Some(asked) = self.reports {
            let key = if asked {
                "mtaSts.reportsAsked"
            } else {
                "mtaSts.reportsNot"
            };
            rows.push(("mtaSts.reports", language.text(key).to_owned()));
        }
        rows
    }

    pub(crate) fn valid(&self) -> bool {
        is_saved_name(&self.domain)
            && match &self.end {
                MtaStsEnd::Policy { policy } => policy.valid(),
                MtaStsEnd::BadFile { problem } => problem.valid(),
                MtaStsEnd::BadRecord { problem } => match problem {
                    RecordProblem::Several { count } => *count > 1,
                    RecordProblem::Unreadable {} => true,
                },
                MtaStsEnd::Shared { suffix } => levels(&self.domain)[1..].contains(suffix),
                MtaStsEnd::NotPublic {} => self.reports.is_none(),
                MtaStsEnd::Missing {} | MtaStsEnd::NoMail {} | MtaStsEnd::NoAnswer {} => true,
            }
    }
}

#[cfg(test)]
mod tests;
