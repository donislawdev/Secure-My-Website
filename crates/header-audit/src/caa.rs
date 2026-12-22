//! Which certificate authorities may issue a certificate for a host (CAA, RFC 8659),
//! asked once per host in a scan.
//!
//! The records that count are those of the host, or of its nearest parent domain that has
//! any. Every level is asked at once. The report keeps the names of the authorities and
//! how many values cannot be read, not the other parts of a record, which can name an
//! account at the authority.

use crate::dns::{self, Answer, CaaRecord};
use crate::text::{Language, fill};
use reqwest::Url;
use serde::{Deserialize, Serialize};

/// Names of authorities kept for ordinary and for wildcard certificates.
pub const MAX_ISSUERS: usize = 10;
const MAX_NAME_BYTES: usize = 253;

/// Top-level names nobody can register: reserved ones (RFC 6761, RFC 6762 with its
/// appendix G, RFC 7686, RFC 9476) and `internal`, which ICANN set aside for private use.
const PRIVATE_SUFFIXES: &[&str] = &[
    "alt",
    "corp",
    "example",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "invalid",
    "lan",
    "local",
    "localhost",
    "onion",
    "private",
    "test",
];

/// Properties a certificate authority may meet. One that is not here and is marked
/// critical stops every authority.
/// https://www.iana.org/assignments/pkix-parameters/pkix-parameters.xhtml#caa-properties
const KNOWN_TAGS: &[&str] = &[
    "issue",
    "issuewild",
    "iodef",
    "contactemail",
    "contactphone",
    "issuemail",
    "issuevmc",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Caa {
    pub host: String,
    pub end: CaaEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum CaaEnd {
    Found {
        records: CaaRecords,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// Neither the host nor a parent domain has any.
    Missing {},
    /// An IP address or a private name, so nothing was asked.
    NotPublic {},
    /// A level that comes before any records did not answer, so they are not known.
    NoAnswer {},
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaaRecords {
    /// The host or the parent domain the records stand at.
    pub domain: String,
    /// Who may issue ordinary certificates, `None` when no record limits it.
    pub issue: Option<Issuers>,
    /// Who may issue wildcard certificates, `None` when `issue` decides.
    pub issue_wildcard: Option<Issuers>,
    /// A critical property no authority knows, which stops all of them.
    pub unknown_critical: bool,
}

/// The authorities named by the records of one kind. None named means nobody may issue.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Issuers {
    pub names: Vec<String>,
    pub count: u32,
    /// Values that break the rules of RFC 8659, which count as naming nobody.
    pub unreadable: u32,
    /// An authority may issue only on conditions, such as one account.
    pub conditions: bool,
}

/// Asks for the CAA records that count for the host of `origin`.
pub(crate) fn probe(origin: &Url) -> Caa {
    look_up(origin, dns::caa)
}

fn look_up(origin: &Url, ask: impl FnOnce(&[String]) -> Vec<Answer<CaaRecord>>) -> Caa {
    let host = origin
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_owned();
    let end = if is_public_name(origin, &host) {
        let levels = levels(&host);
        let answers = ask(&levels);
        nearest(levels, answers)
    } else {
        CaaEnd::NotPublic {}
    };
    Caa { host, end }
}

fn is_public_name(origin: &Url, host: &str) -> bool {
    origin.domain().is_some()
        && host.contains('.')
        && !PRIVATE_SUFFIXES.iter().any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
}

/// The host, then each parent domain up to the top-level one.
fn levels(host: &str) -> Vec<String> {
    let parents = host.match_indices('.').map(|(at, _)| &host[at + 1..]);
    std::iter::once(host)
        .chain(parents)
        .map(str::to_owned)
        .collect()
}

/// The first level with records decides. One without an answer before it could have some.
fn nearest(levels: Vec<String>, answers: Vec<Answer<CaaRecord>>) -> CaaEnd {
    for (domain, answer) in levels.into_iter().zip(answers) {
        match answer {
            Answer::Empty => {}
            Answer::Unknown => return CaaEnd::NoAnswer {},
            Answer::Records(records) => {
                return CaaEnd::Found {
                    records: read(domain, &records),
                };
            }
        }
    }
    CaaEnd::Missing {}
}

fn read(domain: String, records: &[CaaRecord]) -> CaaRecords {
    let mut found = CaaRecords {
        domain,
        ..CaaRecords::default()
    };
    for record in records {
        let tag = record.tag.to_ascii_lowercase();
        match tag.as_str() {
            "issue" => found.issue.get_or_insert_default().add(&record.value),
            "issuewild" => found
                .issue_wildcard
                .get_or_insert_default()
                .add(&record.value),
            _ => found.unknown_critical |= record.critical && !KNOWN_TAGS.contains(&&*tag),
        }
    }
    for issuers in [&mut found.issue, &mut found.issue_wildcard]
        .into_iter()
        .flatten()
    {
        issuers.settle();
    }
    found
}

impl Issuers {
    fn add(&mut self, value: &[u8]) {
        let Some(value) = IssueValue::parse(value) else {
            self.unreadable = self.unreadable.saturating_add(1);
            return;
        };
        let Some(name) = value.issuer else {
            return;
        };
        self.conditions |= value.conditions;
        self.names.push(name);
    }

    /// Servers return records in any order. Two scans of one site have to read the same.
    fn settle(&mut self) {
        self.names.sort_unstable();
        self.names.dedup();
        self.count = u32::try_from(self.names.len()).unwrap_or(u32::MAX);
        self.names.truncate(MAX_ISSUERS);
    }

    fn valid(&self) -> bool {
        self.names.len() <= MAX_ISSUERS
            && self.names.len() as u64 <= u64::from(self.count)
            && (self.count == 0) == self.names.is_empty()
            && self.names.iter().all(|name| {
                is_host_name(name) && !name.bytes().any(|byte| byte.is_ascii_uppercase())
            })
    }

    fn text(&self, language: Language) -> String {
        if self.names.is_empty() {
            return language.text("caa.nobody").to_owned();
        }
        let mut shown = self.names.join(", ");
        let more = u64::from(self.count).saturating_sub(self.names.len() as u64);
        if more > 0 {
            let more = [("count", more.to_string())].into();
            shown.push(' ');
            shown.push_str(&fill(language.text("caa.andMore"), &more));
        }
        shown
    }
}

/// The value of an issue or issuewild record (RFC 8659 section 4.2).
struct IssueValue {
    /// In lower case. `None` names nobody.
    issuer: Option<String>,
    conditions: bool,
}

impl IssueValue {
    /// `None` when the value breaks the grammar, which counts as naming nobody.
    fn parse(value: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(value).ok()?;
        let (issuer, parameters) = match text.split_once(';') {
            Some((issuer, parameters)) => (issuer, trim(parameters)),
            None => (text, ""),
        };
        let issuer = trim(issuer);
        if !issuer.is_empty() && !is_host_name(issuer) {
            return None;
        }
        let conditions = !parameters.is_empty();
        if conditions && !parameters.split(';').all(is_parameter) {
            return None;
        }
        Some(Self {
            issuer: (!issuer.is_empty()).then(|| issuer.to_ascii_lowercase()),
            conditions,
        })
    }
}

/// Spaces and tabs, the only white space the grammar knows.
fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

/// `tag = value`, with a value of printable characters.
fn is_parameter(text: &str) -> bool {
    text.split_once('=').is_some_and(|(tag, value)| {
        is_label(trim(tag)) && trim(value).bytes().all(|byte| byte.is_ascii_graphic())
    })
}

fn is_label(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn is_host_name(text: &str) -> bool {
    text.len() <= MAX_NAME_BYTES && text.split('.').all(is_label)
}

impl CaaRecords {
    /// The rows name who may issue each kind of certificate, whatever kind of record says it.
    fn rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let t = |key: &str| language.text(key).to_owned();
        let anyone = || t("caa.anyone");
        let ordinary = self.issue.as_ref();
        let wildcard = self.issue_wildcard.as_ref().or(ordinary);
        let text = |issuers: Option<&Issuers>| match issuers {
            Some(issuers) => issuers.text(language),
            None => anyone(),
        };
        let mut rows = vec![
            ("caa.domain", self.domain.clone()),
            ("caa.issue", text(ordinary)),
            ("caa.wildcard", text(wildcard)),
        ];
        let both = || ordinary.into_iter().chain(&self.issue_wildcard);
        if both().any(|issuers| issuers.conditions) {
            rows.push(("caa.conditions", t("caa.conditionsValue")));
        }
        let unreadable = self.unreadable();
        if unreadable > 0 {
            rows.push(("caa.unreadable", unreadable.to_string()));
        }
        if self.unknown_critical {
            rows.push(("caa.critical", t("caa.criticalValue")));
        }
        rows
    }

    pub(crate) fn unreadable(&self) -> u64 {
        [&self.issue, &self.issue_wildcard]
            .into_iter()
            .flatten()
            .map(|issuers| u64::from(issuers.unreadable))
            .sum()
    }

    fn valid(&self, host: &str) -> bool {
        levels(host).contains(&self.domain)
            && [&self.issue, &self.issue_wildcard]
                .into_iter()
                .flatten()
                .all(Issuers::valid)
    }
}

impl Caa {
    /// Where the records stand and who may issue, or which names were asked about.
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(&'static str, String)> {
        match &self.end {
            CaaEnd::Found { records } => records.rows(language),
            CaaEnd::Missing {} | CaaEnd::NoAnswer {} => {
                vec![("caa.asked", levels(&self.host).join(", "))]
            }
            CaaEnd::NotPublic {} => Vec::new(),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        // A name with an underscore is no host name by the rules, and works all the same.
        let shown = !self.host.is_empty()
            && self.host.len() <= MAX_NAME_BYTES
            && self.host.bytes().all(|byte| byte.is_ascii_graphic());
        shown
            && match &self.end {
                CaaEnd::Found { records } => records.valid(&self.host),
                CaaEnd::Missing {} | CaaEnd::NotPublic {} | CaaEnd::NoAnswer {} => true,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::{Answer, Caa, CaaEnd, CaaRecord, CaaRecords, IssueValue, look_up};
    use crate::text::Language;
    use reqwest::Url;

    fn record(tag: &str, value: &str) -> CaaRecord {
        CaaRecord {
            critical: false,
            tag: tag.into(),
            value: value.into(),
        }
    }

    /// Looks up `address` where each listed name has the answer next to it.
    fn found(address: &str, zone: &[(&str, Answer<CaaRecord>)]) -> Caa {
        let caa = look_up(&Url::parse(address).unwrap(), |names| {
            names
                .iter()
                .map(|name| {
                    let known = zone.iter().find(|(listed, _)| listed == name);
                    known.map_or(Answer::Empty, |(_, answer)| answer.clone())
                })
                .collect()
        });
        assert!(caa.valid(), "{caa:?}");
        let saved = serde_json::to_string(&caa).unwrap();
        assert_eq!(serde_json::from_str::<Caa>(&saved).unwrap(), caa);
        caa
    }

    fn records(records: Vec<CaaRecord>) -> CaaRecords {
        let zone = [("shop.example.com", Answer::Records(records))];
        match found("https://shop.example.com/", &zone).end {
            CaaEnd::Found { records } => records,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_nearest_name_with_records_decides() {
        let ca = |name: &str| Answer::Records(vec![record("issue", name)]);
        let domain = |zone: &[(&str, Answer<CaaRecord>)]| match found(
            "https://a.shop.example.com:8443/x",
            zone,
        )
        .end
        {
            CaaEnd::Found { records } => records.domain,
            CaaEnd::Missing {} => "missing".into(),
            CaaEnd::NoAnswer {} => "no answer".into(),
            CaaEnd::NotPublic {} => "not public".into(),
        };
        assert_eq!(domain(&[]), "missing");
        let both = [("example.com", ca("far")), ("shop.example.com", ca("near"))];
        assert_eq!(domain(&both), "shop.example.com");
        assert_eq!(domain(&both[..1]), "example.com");
        assert_eq!(domain(&[("com", ca("registry"))]), "com");
        // What did not answer could have records that count before the ones found.
        let unsure = [
            ("example.com", ca("far")),
            ("shop.example.com", Answer::Unknown),
        ];
        assert_eq!(domain(&unsure), "no answer");
        let settled = [
            ("example.com", Answer::Unknown),
            ("shop.example.com", ca("near")),
        ];
        assert_eq!(domain(&settled), "shop.example.com");
    }

    #[test]
    fn private_names_and_ip_addresses_are_never_asked_about() {
        for address in [
            "https://localhost/",
            "https://shop.localhost/",
            "https://127.0.0.1:8443/",
            "https://[::1]/",
            "https://intranet/",
            "https://shop.test/",
            "https://printer.local/",
            "https://router.home.arpa/",
            "https://db.internal./",
        ] {
            let url = Url::parse(address).unwrap();
            let caa = look_up(&url, |names| panic!("{address} was asked as {names:?}"));
            assert_eq!(caa.end, CaaEnd::NotPublic {}, "{address}");
            assert!(caa.valid(), "{caa:?}");
        }
        // The same words elsewhere in a name are nobody's private network.
        for address in [
            "https://test.example.com/",
            "https://mylocal.com./",
            "https://alt.pl/",
        ] {
            assert_eq!(found(address, &[]).end, CaaEnd::Missing {}, "{address}");
        }
    }

    #[test]
    fn issue_values_are_read_by_the_grammar_of_rfc_8659() {
        let issuer = |value: &str| {
            IssueValue::parse(value.as_bytes()).map(|value| (value.issuer, value.conditions))
        };
        let named = |name: &str, conditions| Some((Some(name.to_owned()), conditions));
        assert_eq!(issuer("letsencrypt.org"), named("letsencrypt.org", false));
        assert_eq!(issuer(" \tDigiCert.com "), named("digicert.com", false));
        assert_eq!(issuer("ca1.example.net;"), named("ca1.example.net", false));
        let account = "ca1.example.net; account=230123; validationmethods=dns-01";
        assert_eq!(issuer(account), named("ca1.example.net", true));
        assert_eq!(issuer(";"), Some((None, false)));
        assert_eq!(issuer(""), Some((None, false)));
        for broken in [
            "%%%%%",
            "https://letsencrypt.org",
            "letsencrypt.org.",
            "letsencrypt.org digicert.com",
            "letsencrypt.org, digicert.com",
            "-ca.example",
            "ca.example; account",
            "ca.example; account=1;",
            "ca.example; account=a b",
            "ca\u{17c}.example",
        ] {
            assert_eq!(issuer(broken), None, "{broken}");
        }
        assert!(IssueValue::parse(&[0xFF, b'a']).is_none());
    }

    #[test]
    fn records_are_counted_once_and_kept_short() {
        let read = records(vec![
            record(
                "ISSUE",
                "letsencrypt.org; accounturi=https://ca.test/acct/1",
            ),
            record("issue", "LetsEncrypt.org"),
            record("issue", "https://ca.test"),
            record("issuewild", ";"),
            record("iodef", "mailto:security@shop.test"),
        ]);
        let issue = read.issue.as_ref().unwrap();
        assert_eq!((issue.count, issue.unreadable), (1, 1));
        assert_eq!(issue.names, ["letsencrypt.org"]);
        assert!(issue.conditions);
        assert_eq!(read.issue_wildcard.as_ref().unwrap().names, [""; 0]);
        assert_eq!(read.unreadable(), 1);
        assert!(!read.unknown_critical);
        let saved = serde_json::to_string(&read).unwrap();
        for private in ["acct", "security@", "https://"] {
            assert!(!saved.contains(private), "{private} is in {saved}");
        }
        let many: Vec<_> = (0..30)
            .map(|at| record("issue", &format!("ca{at}.test")))
            .collect();
        let turned = many.iter().rev().cloned().collect();
        let many = records(many).issue.unwrap();
        assert_eq!((many.count, many.names.len()), (30, super::MAX_ISSUERS));
        assert!(many.text(Language::En).ends_with("and 20 more"));
        assert_eq!(
            records(turned).issue.unwrap(),
            many,
            "the order of the servers"
        );
    }

    #[test]
    fn only_an_unknown_kind_marked_critical_stops_everybody() {
        let critical = |tag: &str| {
            let mut record = record(tag, "x");
            record.critical = true;
            records(vec![record]).unknown_critical
        };
        assert!(critical("tbs"));
        assert!(!critical("issue"));
        assert!(!critical("IODEF"));
        assert!(!records(vec![record("tbs", "x")]).unknown_critical);
    }

    #[test]
    fn a_changed_report_is_refused() {
        let good = found(
            "https://shop.example.com/",
            &[(
                "example.com",
                Answer::Records(vec![record("issue", "ca.test")]),
            )],
        );
        let change = |change: fn(&mut CaaRecords)| {
            let mut changed = good.clone();
            if let CaaEnd::Found { records } = &mut changed.end {
                change(records);
            }
            changed.valid()
        };
        assert!(change(|_| {}));
        assert!(!change(|records| records.domain = "other.com".into()));
        assert!(!change(|records| records.issue.as_mut().unwrap().count = 0));
        assert!(!change(|records| {
            records.issue.as_mut().unwrap().names = vec!["a b".into()];
        }));
        let mut nameless = good.clone();
        nameless.host = String::new();
        assert!(!nameless.valid());
    }
}
