//! Set-Cookie fields as a browser would store them, following
//! draft-ietf-httpbis-rfc6265bis-22, sections 5.6 and 5.7.
//!
//! Cookie values are never retained. Only their length counts toward the size
//! limit, and a nameless cookie's value is read only to check its prefix.

#[cfg(test)]
mod tests;

use super::{date, finding};
use crate::{Finding, ObservedSettings, Status, text::Language};
use reqwest::{Url, header::HeaderMap};
use serde::{Deserialize, Serialize};

/// Records kept in a report. Fields beyond it still count toward the result.
pub const MAX_RECORDS: usize = 24;
/// Bytes of names and domains kept in a report.
pub const MAX_TEXT_BYTES: usize = 2048;
pub const MAX_NAME_BYTES: usize = 64;
const MAX_DOMAIN_BYTES: usize = 253;
/// Set-Cookie fields one audit can see: every field of every followed response.
pub const MAX_OBSERVED: usize = crate::MAX_FIELDS * (crate::MAX_REDIRECTS + 1);
const MAX_PAIR_BYTES: usize = 4096;
const MAX_ATTRIBUTE_VALUE_BYTES: usize = 1024;
/// Browsers shorten longer lifetimes to 400 days (section 5.5).
pub const MAX_LIFETIME_SECONDS: u32 = 34_560_000;

/// The cookies set by the responses of one audit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieInventory {
    /// Set-Cookie fields seen in all responses, including those not listed.
    pub observed: u16,
    /// The first fields in the order received, within the report budget.
    pub records: Vec<CookieRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieRecord {
    /// Empty for a cookie without a name. None when the name is not shown
    /// because it is long or contains characters outside printable ASCII.
    pub name: Option<String>,
    pub channel: Channel,
    pub effect: Effect,
    /// Lifetime of a persistent cookie, at most 400 days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u32>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    /// The Domain attribute when it matches the host. None means this host only,
    /// or a Domain that does not match and is not shown.
    pub domain: Option<String>,
    pub path: PathScope,
    pub status: Status,
    pub notes: Vec<CookieNote>,
}

/// Whether the response that set the cookie was encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Channel {
    Https,
    Http,
}

/// What a browser does with the field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Effect {
    Session,
    Persistent,
    Removal,
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SameSite {
    Strict,
    Lax,
    None,
    Absent,
    Unrecognized,
}

/// The path the browser stores. Its value is never kept in a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PathScope {
    Root,
    Specific,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CookieNote {
    RejectedCharacters,
    RejectedSize,
    RejectedEmpty,
    RejectedDomain,
    RejectedSecureOverHttp,
    RejectedSameSiteNone,
    RejectedSecurePrefix,
    RejectedHostPrefix,
    RejectedHttpPrefix,
    RejectedNamelessPrefix,
    SetOverHttp,
    NotSecure,
    /// Scripts can read a cookie that keeps somebody signed in.
    SessionReadable,
    ScriptReadable,
    SameSiteAbsent,
    SameSiteUnrecognized,
    SameSiteNone,
    SharedWithSubdomains,
    DomainTopLevel,
    LifetimeCapped,
    LifetimeIgnored,
}

impl CookieNote {
    pub const fn key(self) -> &'static str {
        match self {
            Self::RejectedCharacters => "cookie.rejectedCharacters",
            Self::RejectedSize => "cookie.rejectedSize",
            Self::RejectedEmpty => "cookie.rejectedEmpty",
            Self::RejectedDomain => "cookie.rejectedDomain",
            Self::RejectedSecureOverHttp => "cookie.rejectedSecureOverHttp",
            Self::RejectedSameSiteNone => "cookie.rejectedSameSiteNone",
            Self::RejectedSecurePrefix => "cookie.rejectedSecurePrefix",
            Self::RejectedHostPrefix => "cookie.rejectedHostPrefix",
            Self::RejectedHttpPrefix => "cookie.rejectedHttpPrefix",
            Self::RejectedNamelessPrefix => "cookie.rejectedNamelessPrefix",
            Self::SetOverHttp => "cookie.setOverHttp",
            Self::NotSecure => "cookie.notSecure",
            Self::SessionReadable => "cookie.sessionReadable",
            Self::ScriptReadable => "cookie.scriptReadable",
            Self::SameSiteAbsent => "cookie.sameSiteAbsent",
            Self::SameSiteUnrecognized => "cookie.sameSiteUnrecognized",
            Self::SameSiteNone => "cookie.sameSiteNone",
            Self::SharedWithSubdomains => "cookie.sharedWithSubdomains",
            Self::DomainTopLevel => "cookie.domainTopLevel",
            Self::LifetimeCapped => "cookie.lifetimeCapped",
            Self::LifetimeIgnored => "cookie.lifetimeIgnored",
        }
    }

    pub const fn rejects(self) -> bool {
        matches!(
            self,
            Self::RejectedCharacters
                | Self::RejectedSize
                | Self::RejectedEmpty
                | Self::RejectedDomain
                | Self::RejectedSecureOverHttp
                | Self::RejectedSameSiteNone
                | Self::RejectedSecurePrefix
                | Self::RejectedHostPrefix
                | Self::RejectedHttpPrefix
                | Self::RejectedNamelessPrefix
        )
    }

    const fn status(self) -> Status {
        match self {
            Self::SetOverHttp | Self::NotSecure | Self::SessionReadable => Status::Warning,
            Self::ScriptReadable
            | Self::SameSiteAbsent
            | Self::SameSiteUnrecognized
            | Self::SameSiteNone
            | Self::SharedWithSubdomains => Status::Review,
            Self::DomainTopLevel | Self::LifetimeCapped | Self::LifetimeIgnored => Status::Info,
            _ => Status::Warning,
        }
    }
}

/// Collects the cookies of every response of one audit, in order.
#[derive(Default)]
pub(crate) struct Collector {
    inventory: CookieInventory,
    text_bytes: usize,
    rejected: bool,
    unencrypted: bool,
    session_readable: bool,
    review: bool,
    stored: bool,
}

impl Collector {
    /// Records the cookies of one response and says whether it sets a cookie
    /// the browser keeps. Removals and rejected fields do not count.
    pub(crate) fn observe(&mut self, url: &Url, headers: &HeaderMap) -> bool {
        self.observe_at(url, headers, date::now())
    }

    pub(crate) fn observe_at(&mut self, url: &Url, headers: &HeaderMap, now: i64) -> bool {
        let mut stored = false;
        for field in headers.get_all("set-cookie") {
            let record = record(url, field.as_bytes(), now);
            self.rejected |= record.effect == Effect::Rejected;
            stored |= matches!(record.effect, Effect::Session | Effect::Persistent);
            for note in &record.notes {
                self.unencrypted |= matches!(note, CookieNote::SetOverHttp | CookieNote::NotSecure);
                self.session_readable |= *note == CookieNote::SessionReadable;
                self.review |= note.status() == Status::Review;
            }
            let inventory = &mut self.inventory;
            let bytes = record.text_bytes();
            // Keep a prefix of the received fields, so a gap never hides an
            // earlier cookie while a later one is listed.
            if usize::from(inventory.observed) == inventory.records.len()
                && inventory.records.len() < MAX_RECORDS
                && self.text_bytes + bytes <= MAX_TEXT_BYTES
            {
                self.text_bytes += bytes;
                inventory.records.push(record);
            }
            inventory.observed = inventory.observed.saturating_add(1);
        }
        self.stored |= stored;
        stored
    }

    /// The cookies check, with the inventory stored in the settings.
    pub(crate) fn finish(self, settings: &mut ObservedSettings) -> Finding {
        let (status, detail) = if self.inventory.observed == 0 {
            (Status::NotApplicable, "detail.cookiesNone")
        } else if self.rejected {
            (Status::Warning, "detail.cookiesRejected")
        } else if self.unencrypted {
            (Status::Warning, "detail.cookiesUnencrypted")
        } else if self.session_readable {
            (Status::Warning, "detail.cookiesSession")
        } else if self.review {
            (Status::Review, "detail.cookiesReview")
        } else if !self.stored {
            (Status::Info, "detail.cookiesRemoval")
        } else {
            (Status::Pass, "detail.cookies")
        };
        settings.cookies = (self.inventory.observed > 0).then_some(self.inventory);
        finding("cookies", status, detail)
    }
}

const fn is_whitespace(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !is_whitespace(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !is_whitespace(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn split_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|b| *b == separator)?;
    Some((&bytes[..at], &bytes[at + 1..]))
}

fn starts_with_ignore_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// A name a report may show: short printable ASCII. Empty means no name.
fn shown_name(name: &[u8]) -> Option<String> {
    (name.len() <= MAX_NAME_BYTES && name.iter().all(|b| (0x20..=0x7E).contains(b)))
        .then(|| name.iter().map(|b| char::from(*b)).collect())
}

/// Section 5.6.2: an optional minus sign and digits. Saturates far past 400 days.
fn max_age(value: &[u8]) -> Option<i64> {
    let (negative, digits) = match value {
        [b'-', rest @ ..] => (true, rest),
        _ => (false, value),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = digits.iter().fold(0_i64, |n, digit| {
        n.saturating_mul(10).saturating_add(i64::from(digit - b'0'))
    });
    Some(if negative { -number } else { number })
}

/// Section 5.1.4: the directory of the request path.
fn default_path_is_root(url: &Url) -> bool {
    let path = url.path();
    !path.starts_with('/') || path.rfind('/') == Some(0)
}

/// Section 5.1.3. Url keeps a domain in lower-case ASCII.
fn domain_matches(url: &Url, domain: &str) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    host == domain
        || (url.domain().is_some()
            && host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

struct Attributes {
    secure: bool,
    http_only: bool,
    same_site: SameSite,
    /// The last Domain value, without a leading dot, in lower case.
    domain: Option<Vec<u8>>,
    /// The last Path: Some(true) when it stores "/".
    path_root: Option<bool>,
    max_age: Option<i64>,
    expires: Option<i64>,
    lifetime_ignored: bool,
}

/// Section 5.6, the unparsed-attributes algorithm.
fn attributes(url: &Url, unparsed: &[u8]) -> Attributes {
    let mut found = Attributes {
        secure: false,
        http_only: false,
        same_site: SameSite::Absent,
        domain: None,
        path_root: None,
        max_age: None,
        expires: None,
        lifetime_ignored: false,
    };
    if unparsed.is_empty() {
        return found;
    }
    for av in unparsed.split(|b| *b == b';') {
        let (name, value) = split_once(av, b'=').unwrap_or((av, &[]));
        let (name, value) = (trim(name), trim(value));
        if value.len() > MAX_ATTRIBUTE_VALUE_BYTES {
            continue;
        }
        if name.eq_ignore_ascii_case(b"expires") {
            match date::parse(value) {
                Some(time) => found.expires = Some(time),
                None => found.lifetime_ignored = true,
            }
        } else if name.eq_ignore_ascii_case(b"max-age") {
            match max_age(value) {
                Some(seconds) => found.max_age = Some(seconds),
                None => found.lifetime_ignored = true,
            }
        } else if name.eq_ignore_ascii_case(b"domain") {
            found.domain = Some(
                value
                    .strip_prefix(b".")
                    .unwrap_or(value)
                    .to_ascii_lowercase(),
            );
        } else if name.eq_ignore_ascii_case(b"path") {
            found.path_root = Some(if value.first() == Some(&b'/') {
                value == b"/"
            } else {
                default_path_is_root(url)
            });
        } else if name.eq_ignore_ascii_case(b"secure") {
            found.secure = true;
        } else if name.eq_ignore_ascii_case(b"httponly") {
            found.http_only = true;
        } else if name.eq_ignore_ascii_case(b"samesite") {
            found.same_site = if value.eq_ignore_ascii_case(b"none") {
                SameSite::None
            } else if value.eq_ignore_ascii_case(b"strict") {
                SameSite::Strict
            } else if value.eq_ignore_ascii_case(b"lax") {
                SameSite::Lax
            } else {
                SameSite::Unrecognized
            };
        }
    }
    found
}

/// One Set-Cookie field as a browser receives it from a top-level navigation.
fn record(url: &Url, field: &[u8], now: i64) -> CookieRecord {
    let channel = if url.scheme() == "https" {
        Channel::Https
    } else {
        Channel::Http
    };
    let mut record = CookieRecord {
        name: None,
        channel,
        effect: Effect::Rejected,
        seconds: None,
        secure: false,
        http_only: false,
        same_site: SameSite::Absent,
        domain: None,
        path: PathScope::Root,
        status: Status::Warning,
        notes: Vec::new(),
    };
    let reject = |mut record: CookieRecord, note| {
        record.notes = vec![note];
        record
    };
    if field
        .iter()
        .any(|b| matches!(b, 0x00..=0x08 | 0x0A..=0x1F | 0x7F))
    {
        return reject(record, CookieNote::RejectedCharacters);
    }
    let (pair, unparsed) = split_once(field, b';').unwrap_or((field, &[]));
    let (name, value) = match split_once(pair, b'=') {
        Some((name, value)) => (trim(name), trim(value)),
        None => (&[][..], trim(pair)),
    };
    record.name = shown_name(name);
    let found = attributes(url, unparsed);
    record.secure = found.secure;
    record.http_only = found.http_only;
    record.same_site = found.same_site;
    let path_root = found.path_root.unwrap_or_else(|| default_path_is_root(url));
    record.path = if path_root {
        PathScope::Root
    } else {
        PathScope::Specific
    };
    if name.len() + value.len() > MAX_PAIR_BYTES {
        return reject(record, CookieNote::RejectedSize);
    }
    if name.is_empty() && value.is_empty() {
        return reject(record, CookieNote::RejectedEmpty);
    }
    match shared_domain(url, &found) {
        Ok(domain) => record.domain = domain,
        Err(note) => return reject(record, note),
    }
    if let Some(note) = rejection(channel, name, value, &found) {
        return reject(record, note);
    }
    // Max-Age wins over Expires. Both are shortened to the lifetime limit.
    let lifetime = found
        .max_age
        .or_else(|| found.expires.map(|time| time.saturating_sub(now)));
    record.keep(lifetime);
    if record.effect != Effect::Removal {
        record.describe(url, name, &found);
    }
    record
}

/// The domain whose hosts all receive the cookie, or none when one host does.
fn shared_domain(url: &Url, found: &Attributes) -> Result<Option<String>, CookieNote> {
    let domain = found.domain.as_deref().unwrap_or_default();
    if domain.is_empty() {
        return Ok(None);
    }
    let domain = std::str::from_utf8(domain)
        .ok()
        .filter(|domain| domain.len() <= MAX_DOMAIN_BYTES && domain_matches(url, domain))
        .ok_or(CookieNote::RejectedDomain)?;
    // An IP address matches only itself, so it has no subdomains to share with.
    Ok(url.domain().map(|_| domain.to_owned()))
}

/// Why a browser refuses the attributes of a cookie, or the prefix of its name.
fn rejection(
    channel: Channel,
    name: &[u8],
    value: &[u8],
    found: &Attributes,
) -> Option<CookieNote> {
    if found.secure && channel == Channel::Http {
        return Some(CookieNote::RejectedSecureOverHttp);
    }
    if found.same_site == SameSite::None && !found.secure {
        return Some(CookieNote::RejectedSameSiteNone);
    }
    if starts_with_ignore_case(name, b"__Secure-") && !found.secure {
        return Some(CookieNote::RejectedSecurePrefix);
    }
    let host_only = found.domain.as_ref().is_none_or(Vec::is_empty);
    if starts_with_ignore_case(name, b"__Host-")
        && !(found.secure && host_only && found.path_root == Some(true))
    {
        return Some(CookieNote::RejectedHostPrefix);
    }
    // Chrome since version 140 and Firefox since 143. The rest of __Host-Http- is above.
    let http_only = [&b"__Http-"[..], b"__Host-Http-"];
    if http_only.iter().any(|p| starts_with_ignore_case(name, p))
        && !(found.secure && found.http_only)
    {
        return Some(CookieNote::RejectedHttpPrefix);
    }
    let prefixed = PREFIXES.iter().any(|p| starts_with_ignore_case(value, p));
    (name.is_empty() && prefixed).then_some(CookieNote::RejectedNamelessPrefix)
}

/// What the start of a name asks browsers to check. The longer one comes first.
const PREFIXES: [&[u8]; 4] = [b"__Host-Http-", b"__Host-", b"__Http-", b"__Secure-"];

/// Names frameworks give the cookie that keeps somebody signed in, by their documentation:
/// PHP, Java, ASP, ASP.NET, ColdFusion, Express, Laravel, CodeIgniter, Django, Spring, Flask,
/// Rack, Rails, Koa, Moodle and Devise. Their scripts never need to read it.
const SESSION_NAMES: [&str; 24] = [
    "PHPSESSID",
    "JSESSIONID",
    "JSESSIONIDSSO",
    "ASP.NET_SessionId",
    ".ASPXAUTH",
    ".AspNet.ApplicationCookie",
    ".AspNetCore.Session",
    ".AspNetCore.Cookies",
    ".AspNetCore.Identity.Application",
    "CFID",
    "CFTOKEN",
    "connect.sid",
    "laravel_session",
    "ci_session",
    "sessionid",
    "session",
    "rack.session",
    "_session_id",
    "koa.sess",
    "MoodleSession",
    "remember_user_token",
    "next-auth.session-token",
    "authjs.session-token",
    "SimpleSAMLSessionID",
];

/// Names that go on with a number or a hash: classic ASP, WordPress and Laravel.
const SESSION_STARTS: [&str; 4] = [
    "ASPSESSIONID",
    "wordpress_logged_in_",
    "wordpress_sec_",
    "remember_web_",
];

/// Whether the name says that the cookie keeps somebody signed in.
fn keeps_signed_in(name: &[u8]) -> bool {
    let name = PREFIXES
        .iter()
        .find(|prefix| starts_with_ignore_case(name, prefix))
        .map_or(name, |prefix| &name[prefix.len()..]);
    let starts = |start: &str| starts_with_ignore_case(name, start.as_bytes());
    // Drupal: SESS or SSESS and a hash of the address of the site.
    let hash = name
        .strip_prefix(b"SSESS")
        .or_else(|| name.strip_prefix(b"SESS"));
    SESSION_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
        || SESSION_STARTS.into_iter().any(starts)
        || hash.is_some_and(|hash| hash.len() == 32 && hash.iter().all(u8::is_ascii_hexdigit))
}

/// Most severe first.
const fn severity(status: Status) -> u8 {
    match status {
        Status::Warning => 0,
        Status::Review => 1,
        Status::Info => 2,
        Status::Pass | Status::NotApplicable => 3,
    }
}

impl CookieRecord {
    /// How long a browser keeps the cookie. A lifetime that is over removes it.
    fn keep(&mut self, lifetime: Option<i64>) {
        let Some(seconds) = lifetime else {
            self.effect = Effect::Session;
            return;
        };
        if seconds <= 0 {
            self.effect = Effect::Removal;
            self.status = Status::Info;
            return;
        }
        self.effect = Effect::Persistent;
        let kept = u32::try_from(seconds).map_or(MAX_LIFETIME_SECONDS, |seconds| {
            seconds.min(MAX_LIFETIME_SECONDS)
        });
        self.seconds = Some(kept);
        if seconds > i64::from(kept) {
            self.notes.push(CookieNote::LifetimeCapped);
        }
    }

    /// Notes what the attributes of a stored cookie mean, and judges it by the worst.
    fn describe(&mut self, url: &Url, name: &[u8], found: &Attributes) {
        let notes = &mut self.notes;
        match self.channel {
            Channel::Http => notes.insert(0, CookieNote::SetOverHttp),
            Channel::Https if !found.secure => notes.insert(0, CookieNote::NotSecure),
            Channel::Https => {}
        }
        if !found.http_only {
            notes.push(if keeps_signed_in(name) {
                CookieNote::SessionReadable
            } else {
                CookieNote::ScriptReadable
            });
        }
        match found.same_site {
            SameSite::Absent => notes.push(CookieNote::SameSiteAbsent),
            SameSite::Unrecognized => notes.push(CookieNote::SameSiteUnrecognized),
            SameSite::None => notes.push(CookieNote::SameSiteNone),
            SameSite::Strict | SameSite::Lax => {}
        }
        if let Some(domain) = &self.domain {
            notes.push(CookieNote::SharedWithSubdomains);
            if !domain.contains('.') && url.host_str() != Some(domain) {
                notes.push(CookieNote::DomainTopLevel);
            }
        }
        if found.lifetime_ignored {
            notes.push(CookieNote::LifetimeIgnored);
        }
        notes.sort_by_key(|note| severity(note.status()));
        self.status = notes
            .first()
            .map(|note| note.status())
            .filter(|status| *status != Status::Info)
            .unwrap_or(Status::Pass);
    }

    fn text_bytes(&self) -> usize {
        self.name.as_ref().map_or(0, String::len) + self.domain.as_ref().map_or(0, String::len)
    }

    /// A field a report may contain. Rejects anything this audit cannot produce.
    fn valid(&self) -> bool {
        let rejection = self.notes.iter().filter(|note| note.rejects()).count();
        let unique = self
            .notes
            .iter()
            .enumerate()
            .all(|(i, note)| !self.notes[..i].contains(note));
        self.name.as_deref().is_none_or(|name| {
            name.len() <= MAX_NAME_BYTES
                && name.bytes().all(|b| (0x20..=0x7E).contains(&b))
                && name.trim_matches([' ', '\t']) == name
        }) && self.domain.as_deref().is_none_or(|domain| {
            !domain.is_empty()
                && domain.len() <= MAX_DOMAIN_BYTES
                && !domain.starts_with('.')
                && domain.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
                })
        }) && unique
            && self.notes.len() <= 8
            && (self.effect == Effect::Persistent)
                == self
                    .seconds
                    .is_some_and(|s| (1..=MAX_LIFETIME_SECONDS).contains(&s))
            && (self.effect == Effect::Rejected) == (rejection == 1)
            && rejection <= 1
            && (self.effect != Effect::Rejected || self.notes.len() == 1)
            && self.status != Status::NotApplicable
    }

    pub(crate) fn shown_name(&self, language: Language) -> String {
        match self.name.as_deref() {
            Some("") => language.text("cookie.noName").to_owned(),
            Some(name) => name.to_owned(),
            None => language.text("cookie.nameWithheld").to_owned(),
        }
    }

    /// The attributes as one line each, then the notes.
    fn display(&self, language: Language) -> String {
        let t = |key| language.text(key);
        let flag = |set: bool| t(if set { "cookie.yes" } else { "cookie.no" });
        let mut lines = vec![
            format!(
                "{} {}",
                crate::status_marks::status_mark(self.status).text,
                t(self.status.key())
            ),
            t("cookie.attributesLine")
                .replace("{secure}", flag(self.secure))
                .replace("{httpOnly}", flag(self.http_only))
                .replace("{sameSite}", t(self.same_site.key())),
            t("cookie.scopeLine").replace("{scope}", &self.scope(language)),
            t("cookie.lifetimeLine").replace("{lifetime}", &self.lifetime(language)),
        ];
        lines.extend(
            self.notes
                .iter()
                .map(|note| t("cookie.noteLine").replace("{note}", t(note.key()))),
        );
        lines.join("\n")
    }

    pub fn scope(&self, language: Language) -> String {
        let t = |key| language.text(key);
        let host = match &self.domain {
            Some(domain) => t("cookie.domainScope").replace("{domain}", domain),
            None => t("cookie.hostOnly").to_owned(),
        };
        match self.path {
            PathScope::Root => host,
            PathScope::Specific => t("cookie.pathSpecific").replace("{scope}", &host),
        }
    }

    pub fn lifetime(&self, language: Language) -> String {
        let t = |key| language.text(key);
        match (self.effect, self.seconds) {
            (Effect::Persistent, Some(seconds)) => t("cookie.persistent")
                .replace("{seconds}", &seconds.to_string())
                .replace("{days}", &(seconds / 86_400).to_string()),
            (Effect::Removal, _) => t("cookie.removal").to_owned(),
            (Effect::Rejected, _) => t("cookie.rejected").to_owned(),
            _ => t("cookie.session").to_owned(),
        }
    }
}

impl SameSite {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Strict => "cookie.sameSiteStrict",
            Self::Lax => "cookie.sameSiteLax",
            Self::None => "cookie.sameSiteNoneValue",
            Self::Absent => "cookie.notSet",
            Self::Unrecognized => "cookie.unrecognized",
        }
    }
}

impl CookieInventory {
    /// A recorded inventory this audit could have produced.
    pub(crate) fn valid(&self) -> bool {
        self.observed > 0
            && usize::from(self.observed) <= MAX_OBSERVED
            && self.records.len() <= MAX_RECORDS
            && self.records.len() <= usize::from(self.observed)
            && self
                .records
                .iter()
                .map(CookieRecord::text_bytes)
                .sum::<usize>()
                <= MAX_TEXT_BYTES
            && self.records.iter().all(CookieRecord::valid)
    }

    /// The totals: fields seen, and those over the report budget.
    pub fn summary_rows(&self, language: Language) -> Vec<(String, String)> {
        let t = |key| language.text(key);
        let mut rows = vec![(t("cookie.fields").to_owned(), self.observed.to_string())];
        let omitted = usize::from(self.observed) - self.records.len();
        if omitted > 0 {
            rows.push((t("cookie.omitted").to_owned(), omitted.to_string()));
        }
        rows
    }

    /// The totals, then each cookie with its attributes and notes as lines.
    pub fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let mut rows = self.summary_rows(language);
        rows.extend(
            self.records
                .iter()
                .map(|record| (record.shown_name(language), record.display(language))),
        );
        rows
    }
}
