//! The mail records of the domain somebody registered: SPF (RFC 7208) says which servers
//! may send mail for it, DMARC (RFC 9989) what happens to mail that only pretends to come
//! from it. Asked once per domain in a scan.
//!
//! The report keeps what the records say and which of them is broken, not the servers
//! and the report addresses they name.

pub mod dmarc;
pub mod spf;

use crate::dns::{self, Answer};
use crate::domain_name::{self, Registered, is_saved_name, levels};
use crate::text::Language;
use dmarc::DmarcEnd;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use spf::SpfEnd;
use std::time::{Duration, Instant};

/// No further questions after this long. The last one still gets its own 8 seconds, so the
/// whole stops within the 15 seconds every other part of a scan has.
const BUDGET: Duration = Duration::from_secs(7);

/// Asks for the TXT records of names, all at once.
type Ask<'a> = &'a mut dyn FnMut(&[String]) -> Vec<Answer<Vec<u8>>>;
/// What a check found, as rows of a text key and a value.
type Rows = Vec<(&'static str, String)>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mail {
    /// The registered domain, or the host when nothing was asked about it.
    pub domain: String,
    pub end: MailEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum MailEnd {
    Asked {
        spf: SpfEnd,
        dmarc: DmarcEnd,
    },
    /// A site under a name many sites share, such as github.io, without records of its
    /// own. Its owner cannot add any.
    Shared {
        suffix: String,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// An IP address or a private name, so nothing was asked.
    NotPublic {},
}

/// The name the answer of [`probe`] is about, so a scan asks once for each.
pub(crate) fn domain_of(origin: &Url) -> String {
    if domain_name::is_public(origin) {
        domain_name::registered(&domain_name::host(origin)).domain
    } else {
        domain_name::host(origin)
    }
}

/// Asks for the mail records of the domain of `origin`.
pub(crate) fn probe(origin: &Url) -> Mail {
    let started = Instant::now();
    look_up(origin, &mut |names| {
        if started.elapsed() < BUDGET {
            dns::txt(names)
        } else {
            names.iter().map(|_| Answer::Unknown).collect()
        }
    })
}

/// [`probe`] with any way to ask, so it can run without a network.
pub(crate) fn look_up(origin: &Url, ask: Ask<'_>) -> Mail {
    let host = domain_name::host(origin);
    if !domain_name::is_public(origin) {
        return Mail {
            domain: host,
            end: MailEnd::NotPublic {},
        };
    }
    let Registered {
        domain,
        shared_suffix,
    } = domain_name::registered(&host);
    let levels = levels(&domain);
    let mut names = vec![domain.clone()];
    names.extend(levels.iter().map(|level| format!("_dmarc.{level}")));
    let mut answers = ask(&names).into_iter();
    let own = answers.next().unwrap_or(Answer::Unknown);
    let dmarc = dmarc::read(&levels, answers);
    let spf = spf::read(&domain, own, ask);
    let end = match shared_suffix {
        Some(suffix) if spf == SpfEnd::Missing {} && !dmarc.is_at(&domain) => {
            MailEnd::Shared { suffix }
        }
        _ => MailEnd::Asked { spf, dmarc },
    };
    Mail { domain, end }
}

impl Mail {
    pub(crate) fn spf_rows(&self, language: Language) -> Rows {
        self.rows(|spf, _| spf.rows(language))
    }

    pub(crate) fn dmarc_rows(&self, language: Language) -> Rows {
        self.rows(|_, dmarc| dmarc.rows(&self.domain, language))
    }

    /// The domain asked about, then what one check says about it.
    fn rows(&self, check: impl FnOnce(&SpfEnd, &DmarcEnd) -> Rows) -> Rows {
        let mut rows = vec![("mail.domain", self.domain.clone())];
        match &self.end {
            MailEnd::Asked { spf, dmarc } => rows.extend(check(spf, dmarc)),
            MailEnd::Shared { suffix } => rows.push(("mail.suffix", suffix.clone())),
            MailEnd::NotPublic {} => rows.clear(),
        }
        rows
    }

    pub(crate) fn valid(&self) -> bool {
        is_saved_name(&self.domain)
            && match &self.end {
                MailEnd::Asked { spf, dmarc } => spf.valid() && dmarc.valid(&self.domain),
                MailEnd::Shared { suffix } => levels(&self.domain)[1..].contains(suffix),
                MailEnd::NotPublic {} => true,
            }
    }
}

/// Text from a record as a saved report may show it: printable, and not longer than
/// `limit` bytes.
fn shown(text: &str, limit: usize) -> String {
    let mut shown: String = text
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect();
    if shown.len() > limit {
        shown.truncate(limit.saturating_sub(3));
        shown.push_str("...");
    }
    shown
}

#[cfg(test)]
mod tests;
