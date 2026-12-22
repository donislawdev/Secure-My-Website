//! The DMARC record of a domain (RFC 9989 sections 4.7 to 4.10).

use super::Rows;
use crate::dns::Answer;
use crate::domain_name::levels;
use crate::text::{Language, fill};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum DmarcEnd {
    Found {
        record: DmarcRecord,
    },
    /// More than one record at the domain, so receivers use none.
    Several {
        count: u32,
    },
    /// A record that does not start with v=DMARC1, so receivers skip it.
    Unreadable {},
    Missing {},
    NoAnswer {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DmarcRecord {
    /// The domain the record stands at: the one asked about, or the public suffix above.
    pub domain: String,
    /// What the domain asks receivers to do. `None` when they cannot read it.
    pub policy: Option<Policy>,
    /// The weaker of the policies for subdomains that exist and that do not.
    pub subdomains: Option<Policy>,
    /// The domain asks for a policy one step weaker while it tests.
    pub testing: bool,
    /// The domain asks for reports about mail that uses its name.
    pub reports: bool,
}

/// From the weakest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Policy {
    None,
    Quarantine,
    Reject,
}

impl Policy {
    fn parse(value: &str) -> Option<Self> {
        [
            ("none", Self::None),
            ("quarantine", Self::Quarantine),
            ("reject", Self::Reject),
        ]
        .into_iter()
        .find_map(|(name, policy)| value.eq_ignore_ascii_case(name).then_some(policy))
    }

    const fn key(self) -> &'static str {
        match self {
            Self::None => "dmarc.none",
            Self::Quarantine => "dmarc.quarantine",
            Self::Reject => "dmarc.reject",
        }
    }
}

/// The record that counts for the first of `levels`: its own, or the one of a public
/// suffix above it. `answers` are the TXT records of `_dmarc` at each level.
pub(super) fn read(
    levels: &[String],
    answers: impl IntoIterator<Item = Answer<Vec<u8>>>,
) -> DmarcEnd {
    for (index, (domain, answer)) in levels.iter().zip(answers).enumerate() {
        let own = index == 0;
        let texts = match answer {
            Answer::Records(texts) => texts,
            Answer::Empty => continue,
            Answer::Unknown => return DmarcEnd::NoAnswer {},
        };
        let texts: Vec<_> = texts.iter().map(|t| String::from_utf8_lossy(t)).collect();
        let records: Vec<_> = texts.iter().filter_map(|text| tags(text)).collect();
        match records.as_slice() {
            [record] => {
                return DmarcEnd::Found {
                    record: DmarcRecord::read(domain, record, own),
                };
            }
            [] if own && texts.iter().any(|text| looks_like_dmarc(text)) => {
                return DmarcEnd::Unreadable {};
            }
            [_, _, ..] if own => {
                return DmarcEnd::Several {
                    count: u32::try_from(records.len()).unwrap_or(u32::MAX),
                };
            }
            // Receivers drop what they cannot use at a public suffix, and go on.
            _ => {}
        }
    }
    DmarcEnd::Missing {}
}

/// The tags after `v=DMARC1`, or `None` for a text receivers skip.
fn tags(text: &str) -> Option<Vec<(&str, &str)>> {
    let mut parts = text.split(';').map(|part| {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        (name.trim_ascii(), value.trim_ascii())
    });
    let (name, version) = parts.next()?;
    (name.eq_ignore_ascii_case("v") && version == "DMARC1").then(|| parts.collect())
}

fn looks_like_dmarc(text: &str) -> bool {
    text.to_ascii_lowercase().contains("dmarc1")
}

impl DmarcRecord {
    /// `own` when the record stands at the domain itself, not above it.
    fn read(domain: &str, tags: &[(&str, &str)], own: bool) -> Self {
        let tag = |name: &str| {
            let found = tags.iter().find(|(tag, _)| tag.eq_ignore_ascii_case(name));
            found.map(|(_, value)| *value)
        };
        let policy = |name: &str| tag(name).map(Policy::parse);
        // One policy receivers cannot read makes the others count for nothing (4.10.1).
        let readable = [policy("p"), policy("sp"), policy("np")]
            .into_iter()
            .flatten()
            .all(|policy| policy.is_some());
        let main = policy("p").flatten().filter(|_| readable);
        let subdomains = policy("sp").flatten().or(main);
        let missing_subdomains = policy("np").flatten().or(subdomains);
        Self {
            domain: domain.to_owned(),
            // The domain asked about is a subdomain of a public suffix above it.
            policy: main.and(if own { main } else { subdomains }),
            subdomains: main.and(subdomains.min(missing_subdomains)),
            testing: tag("t").is_some_and(|value| value.eq_ignore_ascii_case("y")),
            reports: tag("rua").is_some_and(|value| !value.is_empty()),
        }
    }
}

impl DmarcEnd {
    /// Whether `domain` has something of its own to say about DMARC.
    pub(super) fn is_at(&self, domain: &str) -> bool {
        match self {
            Self::Found { record } => record.domain == domain,
            Self::Several { .. } | Self::Unreadable {} => true,
            Self::Missing {} | Self::NoAnswer {} => false,
        }
    }

    pub(super) fn rows(&self, asked: &str, language: Language) -> Rows {
        let t = |key: &str| language.text(key).to_owned();
        match self {
            Self::Found { record } => record.rows(asked, language),
            Self::Several { count } => {
                let values = [("count", count.to_string())].into();
                vec![("dmarc.problem", fill(&t("dmarc.several"), &values))]
            }
            Self::Unreadable {} => vec![("dmarc.problem", t("dmarc.unreadable"))],
            Self::Missing {} | Self::NoAnswer {} => Vec::new(),
        }
    }

    pub(super) fn valid(&self, asked: &str) -> bool {
        match self {
            Self::Found { record } => {
                levels(asked).contains(&record.domain)
                    && record.policy.is_some() == record.subdomains.is_some()
            }
            Self::Several { count } => *count > 1,
            Self::Unreadable {} | Self::Missing {} | Self::NoAnswer {} => true,
        }
    }
}

impl DmarcRecord {
    fn rows(&self, asked: &str, language: Language) -> Rows {
        let t = |key: &str| language.text(key).to_owned();
        let policy = |policy: Option<Policy>| t(policy.map_or("dmarc.notRead", Policy::key));
        let mut rows = Vec::new();
        if self.domain != asked {
            rows.push(("dmarc.domain", self.domain.clone()));
        }
        rows.push(("dmarc.policy", policy(self.policy)));
        if self.subdomains != self.policy {
            rows.push(("dmarc.subdomains", policy(self.subdomains)));
        }
        if self.testing {
            rows.push(("dmarc.testing", t("dmarc.testingValue")));
        }
        let reports = if self.reports {
            "dmarc.reportsAsked"
        } else {
            "dmarc.reportsNot"
        };
        rows.push(("dmarc.reports", t(reports)));
        rows
    }
}
