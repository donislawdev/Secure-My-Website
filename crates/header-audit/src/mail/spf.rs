//! The SPF record of a domain and the records it includes (RFC 7208), read the way a
//! receiver reads them for a message from a server that no record names.

use super::{Ask, Rows, shown};
use crate::dns::Answer;
use crate::domain_name::{MAX_NAME_BYTES, is_saved_name};
use crate::text::{Language, fill};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    net::{Ipv4Addr, Ipv6Addr},
};

/// DNS lookups one check of a message may take (section 4.6.4).
pub const MAX_LOOKUPS: u32 = 10;
/// Longest part of a record kept to show what is wrong with it.
const MAX_TERM_BYTES: usize = 120;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum SpfEnd {
    Found {
        record: SpfRecord,
    },
    /// Receivers give up on the record, so it protects nothing.
    Broken {
        problem: SpfProblem,
    },
    Missing {},
    NoAnswer {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpfRecord {
    /// What the domain says about servers it does not name. `None` when the record that
    /// says it could not be read.
    pub others: Option<Others>,
    /// DNS lookups counted against the limit of 10.
    pub lookups: u32,
    /// A part of the record depends on each message, so there can be more lookups.
    pub depends_on_message: bool,
    /// An included record did not answer, so there can be more lookups.
    pub unanswered: bool,
}

/// What happens to mail from a server the record does not name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Others {
    /// `-all`
    Refused,
    /// `~all`
    Suspicious,
    /// `?all`, or no `all` at the end.
    NoOpinion,
    /// `+all`, or every address there is.
    Allowed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum SpfProblem {
    /// A domain with more than one SPF record.
    Several { domain: String, count: u32 },
    /// A part of a record that breaks the rules of SPF.
    Term { domain: String, term: String },
    /// An included domain without an SPF record.
    Included { domain: String },
    /// More than 10 DNS lookups.
    Lookups {},
}

/// A record still to be read.
struct Part {
    domain: String,
    /// Its `all` decides about servers no record names: the first record, or the one it
    /// redirects to.
    decides: bool,
    /// Allowing everyone in it allows everyone.
    open: bool,
}

/// Reads the record in `own`, the TXT records of `domain`, and asks for the records it
/// includes, those of one depth at a time.
pub(super) fn read(domain: &str, own: Answer<Vec<u8>>, ask: Ask<'_>) -> SpfEnd {
    let own = match own {
        Answer::Records(texts) => texts,
        Answer::Empty => return SpfEnd::Missing {},
        Answer::Unknown => return SpfEnd::NoAnswer {},
    };
    let first = Part {
        domain: domain.to_owned(),
        decides: true,
        open: true,
    };
    match own_record(&first.domain, &own) {
        Ok(None) => return SpfEnd::Missing {},
        Err(problem) => return SpfEnd::Broken { problem },
        Ok(Some(_)) => {}
    }
    let mut check = Check::default();
    let mut parts = vec![first];
    let mut answers = vec![Answer::Records(own)];
    // Every part after the first took a lookup, so the limit ends this.
    while !parts.is_empty() {
        let mut next = Vec::new();
        for (part, answer) in parts.iter().zip(answers) {
            match check.take(part, answer) {
                Ok(more) => next.extend(more),
                Err(problem) => return SpfEnd::Broken { problem },
            }
        }
        // More questions would not settle what is already missing.
        if check.unanswered {
            break;
        }
        parts = next;
        let names: Vec<_> = parts.iter().map(|part| part.domain.clone()).collect();
        answers = if names.is_empty() {
            Vec::new()
        } else {
            ask(&names)
        };
    }
    SpfEnd::Found {
        record: check.record(),
    }
}

/// What the records read so far add up to.
#[derive(Default)]
struct Check {
    lookups: u32,
    others: Option<Others>,
    everyone: bool,
    depends_on_message: bool,
    unanswered: bool,
}

impl Check {
    /// Adds one record and returns the ones it includes.
    fn take(&mut self, part: &Part, answer: Answer<Vec<u8>>) -> Result<Vec<Part>, SpfProblem> {
        let included = || SpfProblem::Included {
            domain: part.domain.clone(),
        };
        let texts = match answer {
            Answer::Records(texts) => texts,
            Answer::Empty => return Err(included()),
            Answer::Unknown => {
                self.unanswered = true;
                return Ok(Vec::new());
            }
        };
        let record = own_record(&part.domain, &texts)?.ok_or_else(included)?;
        let terms = Terms::read(&record).map_err(|term| SpfProblem::Term {
            domain: part.domain.clone(),
            term: shown(&term, MAX_TERM_BYTES),
        })?;
        self.lookups += terms.lookups;
        if self.lookups > MAX_LOOKUPS {
            return Err(SpfProblem::Lookups {});
        }
        self.everyone |= part.open && terms.everyone;
        if part.decides && terms.redirect.is_none() {
            self.others = Some(terms.all.unwrap_or(Others::NoOpinion));
        }
        let mut next = Vec::new();
        for (target, allows) in terms.includes {
            next.extend(self.follow(target, false, part.open && allows));
        }
        if let Some(target) = terms.redirect {
            next.extend(self.follow(target, part.decides, part.open));
        }
        Ok(next)
    }

    fn follow(&mut self, target: Target, decides: bool, open: bool) -> Option<Part> {
        match target {
            Target::Domain(domain) => Some(Part {
                domain,
                decides,
                open,
            }),
            Target::DependsOnMessage => {
                self.depends_on_message = true;
                None
            }
        }
    }

    fn record(self) -> SpfRecord {
        SpfRecord {
            others: if self.everyone {
                Some(Others::Allowed)
            } else {
                self.others
            },
            lookups: self.lookups,
            depends_on_message: self.depends_on_message,
            unanswered: self.unanswered,
        }
    }
}

/// The one SPF record among the TXT records of a domain (section 4.5).
fn own_record(domain: &str, texts: &[Vec<u8>]) -> Result<Option<String>, SpfProblem> {
    let texts: Vec<_> = texts.iter().map(|t| String::from_utf8_lossy(t)).collect();
    let starts = |text: &str| {
        let version = text.as_bytes().get(..6);
        version.is_some_and(|version| version.eq_ignore_ascii_case(b"v=spf1"))
    };
    let mut records = texts
        .iter()
        .filter(|text| starts(text) && matches!(text.as_bytes().get(6), None | Some(b' ')));
    let count = records.clone().count();
    if count > 1 {
        return Err(SpfProblem::Several {
            domain: domain.to_owned(),
            count: u32::try_from(count).unwrap_or(u32::MAX),
        });
    }
    if let Some(record) = records.next() {
        return Ok(Some(record[6..].to_owned()));
    }
    // Such as `v=spf1;`, which receivers skip as if it were not there. `v=spf10` would be
    // another version.
    let mistyped = |text: &&Cow<'_, str>| {
        starts(text) && !text.as_bytes().get(6).is_some_and(u8::is_ascii_digit)
    };
    match texts.iter().find(mistyped) {
        Some(text) => Err(SpfProblem::Term {
            domain: domain.to_owned(),
            term: shown(text.split(' ').next().unwrap_or_default(), MAX_TERM_BYTES),
        }),
        None => Ok(None),
    }
}

/// Where an include or a redirect points.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Domain(String),
    /// The name is made from the sender or the server of each message.
    DependsOnMessage,
}

/// One record, up to its `all`. Receivers never look at what follows it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Terms {
    lookups: u32,
    /// Each with whether a match allows the server.
    includes: Vec<(Target, bool)>,
    redirect: Option<Target>,
    all: Option<Others>,
    /// A term allows every address there is.
    everyone: bool,
}

impl Terms {
    /// The record after its version, or the first term that breaks the rules. One such
    /// term anywhere makes receivers give up on the whole record (section 4.6).
    fn read(record: &str) -> Result<Self, String> {
        let mut terms = Self::default();
        let mut explained = false;
        for text in record.split(' ').filter(|term| !term.is_empty()) {
            let wrong = || text.to_owned();
            match Term::parse(text).ok_or_else(wrong)? {
                Term::Redirect(_) if terms.redirect.is_some() => return Err(wrong()),
                Term::Redirect(target) => terms.redirect = Some(target),
                Term::Explanation if explained => return Err(wrong()),
                Term::Explanation => explained = true,
                Term::Ignored => {}
                _ if terms.all.is_some() => {}
                Term::All(others) => terms.all = Some(others),
                Term::Include(target, allows) => {
                    terms.lookups += 1;
                    terms.includes.push((target, allows));
                }
                Term::Lookup => terms.lookups += 1,
                Term::Addresses { everyone } => terms.everyone |= everyone,
            }
        }
        terms.everyone |= terms.all == Some(Others::Allowed);
        // `all` always matches, so a redirect next to it never happens (section 6.1).
        if terms.all.is_some() {
            terms.redirect = None;
        } else if terms.redirect.is_some() {
            terms.lookups += 1;
        }
        Ok(terms)
    }
}

/// One term, as far as this check cares.
enum Term {
    All(Others),
    /// With whether a match allows the server.
    Include(Target, bool),
    /// a, mx, ptr and exists, which take a DNS lookup.
    Lookup,
    /// ip4 and ip6.
    Addresses {
        everyone: bool,
    },
    Redirect(Target),
    Explanation,
    /// A modifier SPF does not know, which is allowed.
    Ignored,
}

impl Term {
    /// `None` when the term breaks the grammar of section 12.
    fn parse(text: &str) -> Option<Self> {
        if let Some((name, value)) = text.split_once('=')
            && is_modifier_name(name)
        {
            return match &*name.to_ascii_lowercase() {
                "redirect" => target(value).map(Self::Redirect),
                "exp" => target(value).map(|_| Self::Explanation),
                _ => is_macro_string(value).then_some(Self::Ignored),
            };
        }
        let (others, mechanism) = match text.split_at_checked(1)? {
            ("+", rest) => (Others::Allowed, rest),
            ("-", rest) => (Others::Refused, rest),
            ("~", rest) => (Others::Suspicious, rest),
            ("?", rest) => (Others::NoOpinion, rest),
            _ => (Others::Allowed, text),
        };
        let allows = others == Others::Allowed;
        let end = mechanism.find([':', '/']).unwrap_or(mechanism.len());
        let (name, rest) = mechanism.split_at(end);
        let value = rest.strip_prefix(':');
        match &*name.to_ascii_lowercase() {
            "all" => rest.is_empty().then_some(Self::All(others)),
            "include" => target(value?).map(|target| Self::Include(target, allows)),
            "exists" => target(value?).map(|_| Self::Lookup),
            "a" | "mx" => is_host_range(rest).then_some(Self::Lookup),
            "ptr" => (rest.is_empty() || target(value?).is_some()).then_some(Self::Lookup),
            "ip4" => network::<Ipv4Addr>(value?, 32),
            "ip6" => network::<Ipv6Addr>(value?, 128),
            _ => None,
        }
        .map(|term| match term {
            Self::Addresses { everyone } => Self::Addresses {
                everyone: everyone && allows,
            },
            term => term,
        })
    }
}

fn is_modifier_name(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

/// An address with an optional length, such as `192.0.2.0/24`.
fn network<Address: std::str::FromStr>(value: &str, longest: u8) -> Option<Term> {
    let (address, length) = match value.split_once('/') {
        Some((address, length)) => (address, Some(prefix(length, longest)?)),
        None => (value, None),
    };
    address.parse::<Address>().ok()?;
    Some(Term::Addresses {
        everyone: length == Some(0),
    })
}

/// The number after a slash.
fn prefix(text: &str, longest: u8) -> Option<u8> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let length = digits.then(|| text.parse().ok()).flatten()?;
    (length <= longest).then_some(length)
}

/// What may follow `a` and `mx`: a domain, a length for IPv4 after `/` and one for IPv6
/// after `//`.
fn is_host_range(rest: &str) -> bool {
    // A slash inside braces belongs to a macro.
    let mut inside = false;
    let slash = rest.bytes().position(|byte| {
        inside = (inside || byte == b'{') && byte != b'}';
        byte == b'/' && !inside
    });
    let (domain, lengths) = rest.split_at(slash.unwrap_or(rest.len()));
    let domain_ok = domain.is_empty()
        || domain
            .strip_prefix(':')
            .is_some_and(|name| target(name).is_some());
    let (four, six) = match lengths.split_once("//") {
        Some((four, six)) => (four, Some(six)),
        None => (lengths, None),
    };
    let four_ok = four.is_empty()
        || four
            .strip_prefix('/')
            .is_some_and(|length| prefix(length, 32).is_some());
    domain_ok && four_ok && six.is_none_or(|length| prefix(length, 128).is_some())
}

/// The domain an include, a redirect or another term names (section 7.1).
fn target(text: &str) -> Option<Target> {
    if !is_macro_string(text) {
        return None;
    }
    if !text.contains('%') {
        let name = text.strip_suffix('.').unwrap_or(text);
        let (rest, last) = name.rsplit_once('.')?;
        return (!rest.is_empty() && is_top_label(last) && name.len() <= MAX_NAME_BYTES)
            .then(|| Target::Domain(name.to_ascii_lowercase()));
    }
    let ends_well = text.ends_with('}')
        || text
            .strip_suffix('.')
            .unwrap_or(text)
            .rsplit_once('.')
            .is_some_and(|(_, last)| is_top_label(last));
    ends_well.then_some(Target::DependsOnMessage)
}

/// Letters, digits and hyphens inside, and not a number alone, so an address is no name.
fn is_top_label(text: &str) -> bool {
    crate::domain_name::is_label(text) && !text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Printable characters, where `%` starts one of the forms of section 7.1.
fn is_macro_string(text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find('%') {
        let after = &rest[at + 1..];
        rest = if let Some(inside) = after.strip_prefix('{') {
            let Some((expansion, more)) = inside.split_once('}') else {
                return false;
            };
            if !is_macro(expansion) {
                return false;
            }
            more
        } else if after.starts_with(['%', '_', '-']) {
            &after[1..]
        } else {
            return false;
        };
    }
    text.bytes().all(|byte| byte.is_ascii_graphic())
}

/// A letter, how many labels to keep, `r` to turn them round, and what splits them.
fn is_macro(expansion: &str) -> bool {
    let Some(rest) = expansion.strip_prefix(|letter: char| {
        matches!(
            letter.to_ascii_lowercase(),
            's' | 'l' | 'o' | 'd' | 'i' | 'p' | 'h' | 'c' | 'r' | 't' | 'v'
        )
    }) else {
        return false;
    };
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = rest.strip_prefix(['r', 'R']).unwrap_or(rest);
    rest.bytes().all(|byte| b".-+,/_=".contains(&byte))
}

impl SpfEnd {
    pub(super) fn rows(&self, language: Language) -> Rows {
        let t = |key: &str| language.text(key).to_owned();
        match self {
            Self::Found { record } => {
                let others = record.others.map_or("spf.notRead", Others::key);
                let at_least = record.depends_on_message || record.unanswered;
                let lookups = if at_least {
                    "spf.lookupsAtLeast"
                } else {
                    "spf.lookupsValue"
                };
                let values = [
                    ("count", record.lookups.to_string()),
                    ("max", MAX_LOOKUPS.to_string()),
                ];
                vec![
                    ("spf.others", t(others)),
                    ("spf.lookups", fill(&t(lookups), &values.into())),
                ]
            }
            Self::Broken { problem } => vec![("spf.problem", problem.text(language))],
            Self::Missing {} | Self::NoAnswer {} => Vec::new(),
        }
    }

    pub(super) fn valid(&self) -> bool {
        match self {
            Self::Found { record } => record.lookups <= MAX_LOOKUPS,
            Self::Broken { problem } => match problem {
                SpfProblem::Several { domain, count } => is_saved_name(domain) && *count > 1,
                SpfProblem::Term { domain, term } => {
                    is_saved_name(domain)
                        && !term.is_empty()
                        && term.len() <= MAX_TERM_BYTES
                        && term.bytes().all(|byte| byte.is_ascii_graphic())
                }
                SpfProblem::Included { domain } => is_saved_name(domain),
                SpfProblem::Lookups {} => true,
            },
            Self::Missing {} | Self::NoAnswer {} => true,
        }
    }
}

impl Others {
    const fn key(self) -> &'static str {
        match self {
            Self::Refused => "spf.refused",
            Self::Suspicious => "spf.suspicious",
            Self::NoOpinion => "spf.noOpinion",
            Self::Allowed => "spf.allowed",
        }
    }
}

impl SpfProblem {
    fn text(&self, language: Language) -> String {
        let (key, values) = match self {
            Self::Several { domain, count } => (
                "spf.several",
                vec![("domain", domain.clone()), ("count", count.to_string())],
            ),
            Self::Term { domain, term } => (
                "spf.term",
                vec![("domain", domain.clone()), ("term", term.clone())],
            ),
            Self::Included { domain } => ("spf.included", vec![("domain", domain.clone())]),
            Self::Lookups {} => ("spf.tooMany", vec![("max", MAX_LOOKUPS.to_string())]),
        };
        fill(language.text(key), &values.into_iter().collect())
    }
}
