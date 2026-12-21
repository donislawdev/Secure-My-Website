//! What the final response lets caches do, read from Cache-Control, Expires,
//! Date, Vary and Pragma as RFC 9111 describes. A declaration, not a test of
//! the browser or of any cache between the client and the server.
//!
//! The audit does not read the response body. Two signs mark a response as
//! one user's: a request sent with a token, and a final response that sets a
//! cookie, which a shared cache would store and send again (section 7.3).

#[cfg(test)]
mod tests;

use super::{date, finding};
use crate::{
    Finding, ObservedSettings, Status, auth::RequestAuthentication, evidence::valid_seconds,
    text::Language,
};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

/// Status codes RFC 9110 section 15.1 defines as heuristically cacheable.
const HEURISTIC_STATUS: [u16; 12] = [200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501];

/// A Cache-Control response directive this build understands, in RFC spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Directive {
    MaxAge,
    SMaxage,
    NoCache,
    NoStore,
    Private,
    Public,
    MustRevalidate,
    ProxyRevalidate,
    MustUnderstand,
    NoTransform,
    Immutable,
    StaleWhileRevalidate,
    StaleIfError,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Argument {
    None,
    Seconds(usize),
    /// An optional list of field names, which limits the directive to them.
    Fields,
}

impl Directive {
    const ALL: [Self; 13] = [
        Self::MaxAge,
        Self::SMaxage,
        Self::NoCache,
        Self::NoStore,
        Self::Private,
        Self::Public,
        Self::MustRevalidate,
        Self::ProxyRevalidate,
        Self::MustUnderstand,
        Self::NoTransform,
        Self::Immutable,
        Self::StaleWhileRevalidate,
        Self::StaleIfError,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::MaxAge => "max-age",
            Self::SMaxage => "s-maxage",
            Self::NoCache => "no-cache",
            Self::NoStore => "no-store",
            Self::Private => "private",
            Self::Public => "public",
            Self::MustRevalidate => "must-revalidate",
            Self::ProxyRevalidate => "proxy-revalidate",
            Self::MustUnderstand => "must-understand",
            Self::NoTransform => "no-transform",
            Self::Immutable => "immutable",
            Self::StaleWhileRevalidate => "stale-while-revalidate",
            Self::StaleIfError => "stale-if-error",
        }
    }

    const fn argument(self) -> Argument {
        match self {
            Self::MaxAge => Argument::Seconds(0),
            Self::SMaxage => Argument::Seconds(1),
            Self::StaleWhileRevalidate => Argument::Seconds(2),
            Self::StaleIfError => Argument::Seconds(3),
            Self::NoCache | Self::Private => Argument::Fields,
            _ => Argument::None,
        }
    }
}

/// What one kind of cache may do with the response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reuse {
    /// May not keep a copy.
    NotStored,
    /// Keeps a copy and asks the server before every use.
    AfterCheck,
    /// Shared caches after a request with a token: a separate copy per token.
    PerToken,
    /// Keeps a copy and uses it without asking the server. The response
    /// declares no lifetime, so the cache picks one.
    Heuristic,
    /// Keeps a copy and uses it without asking the server first for this many
    /// seconds, in canonical decimal digits above zero.
    Reuses(String),
}

impl Reuse {
    fn valid(&self) -> bool {
        match self {
            Self::Reuses(seconds) => valid_seconds(seconds) && seconds != "0",
            _ => true,
        }
    }

    fn text(&self, language: Language) -> String {
        let t = |key| language.text(key);
        match self {
            Self::NotStored => t("cache.reuse.notStored").to_owned(),
            Self::AfterCheck => t("cache.reuse.afterCheck").to_owned(),
            Self::PerToken => t("cache.reuse.perToken").to_owned(),
            Self::Heuristic => t("cache.reuse.heuristic").to_owned(),
            Self::Reuses(seconds) => t("cache.reuse.seconds").replace("{seconds}", seconds),
        }
    }
}

/// A qualification of the policy, kept in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Note {
    MustUnderstand,
    QualifiedPrivate,
    QualifiedNoCache,
    Repeated,
    InvalidLifetime,
    Unreadable,
    StaleWhileRevalidate,
    StaleIfError,
    VaryAll,
    Pragma,
}

impl Note {
    const fn key(self) -> &'static str {
        match self {
            Self::MustUnderstand => "cache.note.mustUnderstand",
            Self::QualifiedPrivate => "cache.note.qualifiedPrivate",
            Self::QualifiedNoCache => "cache.note.qualifiedNoCache",
            Self::Repeated => "cache.note.repeated",
            Self::InvalidLifetime => "cache.note.invalidLifetime",
            Self::Unreadable => "cache.note.unreadable",
            Self::StaleWhileRevalidate => "cache.note.staleWhileRevalidate",
            Self::StaleIfError => "cache.note.staleIfError",
            Self::VaryAll => "cache.note.varyAll",
            Self::Pragma => "cache.note.pragma",
        }
    }
}

/// What the final response of an audit lets caches do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachePolicy {
    /// Directives this build understands, each once, in the order first seen.
    /// Their values are not kept.
    pub directives: Vec<Directive>,
    /// Directives this build does not know. Caches ignore those too.
    pub other_directives: u16,
    /// The browser of the user who made the request.
    pub browser: Reuse,
    /// Caches that serve many users, such as a CDN or a proxy.
    pub shared: Reuse,
    /// What shared caches may do with the cookie the final response sets.
    /// None when it sets no cookie the browser keeps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_cookie: Option<Reuse>,
    pub notes: Vec<Note>,
}

impl CachePolicy {
    pub(crate) fn valid(&self) -> bool {
        self.directives
            .iter()
            .enumerate()
            .all(|(index, directive)| !self.directives[..index].contains(directive))
            && self.browser != Reuse::PerToken
            && self.browser.valid()
            && self.shared.valid()
            && self.shared_cookie.as_ref().is_none_or(|cookie| {
                cookie.valid()
                    && (*cookie == self.shared
                        || *cookie == Reuse::NotStored
                        || (*cookie == Reuse::AfterCheck
                            && matches!(self.shared, Reuse::Heuristic | Reuse::Reuses(_))))
            })
            && self.notes.windows(2).all(|pair| pair[0] < pair[1])
    }

    pub(crate) fn rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let mut rows = vec![
            ("cache.browser", self.browser.text(language)),
            ("cache.shared", self.shared.text(language)),
        ];
        if let Some(cookie) = &self.shared_cookie {
            rows.push(("cache.sharedCookie", cookie.text(language)));
        }
        rows.push(("cache.directives", self.directive_text(language)));
        rows.extend(
            self.notes
                .iter()
                .map(|note| ("cache.note", language.text(note.key()).to_owned())),
        );
        rows
    }

    fn directive_text(&self, language: Language) -> String {
        let mut parts: Vec<String> = self
            .directives
            .iter()
            .map(|directive| directive.name().to_owned())
            .collect();
        if self.other_directives > 0 {
            parts.push(
                language
                    .text("cache.otherDirectives")
                    .replace("{count}", &self.other_directives.to_string()),
            );
        }
        if parts.is_empty() {
            language.text("cache.directivesNone").to_owned()
        } else {
            parts.join(", ")
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seconds {
    Valid(u64),
    Invalid,
}

#[derive(Clone, Copy)]
enum Value<'a> {
    Absent,
    Token(&'a [u8]),
    /// The content between the quotes, with any escapes left in place.
    Quoted(&'a [u8]),
}

/// Cache-Control as caches read it: directives they do not know are skipped.
#[derive(Default)]
struct Directives {
    order: Vec<Directive>,
    other: u16,
    /// The unqualified forms. A qualified form limits only the named fields.
    no_cache: bool,
    private: bool,
    /// A qualified form names Set-Cookie.
    no_cache_cookie: bool,
    private_cookie: bool,
    seconds: [Option<Seconds>; 4],
    notes: Vec<Note>,
}

impl Directives {
    fn read(headers: &HeaderMap) -> Self {
        let mut read = Self::default();
        for field in headers.get_all("cache-control") {
            if visible(field.as_bytes()) {
                list(field.as_bytes(), |member| read.member(member));
            } else {
                read.note(Note::Unreadable);
            }
        }
        read
    }

    fn note(&mut self, note: Note) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    fn has(&self, directive: Directive) -> bool {
        self.order.contains(&directive)
    }

    /// RFC 9111 section 4.2.1: a value that cannot be read means expired.
    fn lifetime(&self, directive: Directive) -> Option<u64> {
        let Argument::Seconds(slot) = directive.argument() else {
            return None;
        };
        self.seconds[slot].map(|seconds| match seconds {
            Seconds::Valid(value) => value,
            Seconds::Invalid => 0,
        })
    }

    fn member(&mut self, member: Option<&[u8]>) {
        let Some(member) = member.map(<[u8]>::trim_ascii) else {
            self.note(Note::Unreadable);
            return;
        };
        if member.is_empty() {
            return;
        }
        let Some((name, value)) = split(member) else {
            self.note(Note::Unreadable);
            return;
        };
        let Some(directive) = Directive::ALL
            .into_iter()
            .find(|directive| name.eq_ignore_ascii_case(directive.name().as_bytes()))
        else {
            self.other = self.other.saturating_add(1);
            return;
        };
        match (directive.argument(), value) {
            (Argument::None, Value::Absent) => {}
            // A cache that does not expect a value may not apply the directive.
            (Argument::None, _) => {
                self.note(Note::Unreadable);
                return;
            }
            (Argument::Fields, Value::Absent) => {
                if directive == Directive::NoCache {
                    self.no_cache = true;
                } else {
                    self.private = true;
                }
            }
            (Argument::Fields, value) => {
                let cookie = names_set_cookie(value);
                if directive == Directive::NoCache {
                    self.no_cache_cookie |= cookie;
                    self.note(Note::QualifiedNoCache);
                } else {
                    self.private_cookie |= cookie;
                    self.note(Note::QualifiedPrivate);
                }
            }
            (Argument::Seconds(slot), value) => {
                let found = seconds(value);
                match self.seconds[slot] {
                    None => {
                        if found == Seconds::Invalid {
                            self.note(Note::InvalidLifetime);
                        }
                        self.seconds[slot] = Some(found);
                    }
                    // RFC 9111 section 4.2.1: the first value, or stale.
                    Some(first) if first != found => self.note(Note::Repeated),
                    Some(_) => {}
                }
            }
        }
        if !self.has(directive) {
            self.order.push(directive);
        }
    }
}

fn visible(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| matches!(b, b'\t' | b' '..=b'~'))
}

const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Calls `member` for each element of a comma-separated field, splitting only
/// outside quoted strings. None stands for an unterminated quoted string,
/// which takes the rest of the field.
fn list(value: &[u8], mut member: impl FnMut(Option<&[u8]>)) {
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (index, &byte) in value.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted {
            match byte {
                b'\\' => escaped = true,
                b'"' => quoted = false,
                _ => {}
            }
        } else if byte == b'"' {
            quoted = true;
        } else if byte == b',' {
            member(Some(&value[start..index]));
            start = index + 1;
        }
    }
    member((!quoted).then(|| &value[start..]));
}

/// A directive name and its argument, trimmed of spaces around `=`.
fn split(member: &[u8]) -> Option<(&[u8], Value<'_>)> {
    let (name, value) = match member.iter().position(|b| *b == b'=') {
        Some(index) => (
            member[..index].trim_ascii(),
            Some(member[index + 1..].trim_ascii()),
        ),
        None => (member, None),
    };
    if name.is_empty() || !name.iter().copied().all(is_tchar) {
        return None;
    }
    let value = match value {
        None => Value::Absent,
        Some([b'"', content @ .., b'"']) if quoted_content(content) => Value::Quoted(content),
        Some(token) if !token.is_empty() && token.iter().copied().all(is_tchar) => {
            Value::Token(token)
        }
        Some(_) => return None,
    };
    Some((name, value))
}

/// The inside of a quoted-string: no bare quote and no dangling escape.
fn quoted_content(content: &[u8]) -> bool {
    let mut escaped = false;
    for &byte in content {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return false;
        }
    }
    !escaped
}

/// Whether the field names of a qualified directive include Set-Cookie, in
/// either form (sections 5.2.2.4 and 5.2.2.7). Escapes are not decoded, so an
/// escaped name does not count and the cookie is judged as not protected.
fn names_set_cookie(value: Value<'_>) -> bool {
    let (Value::Token(names) | Value::Quoted(names)) = value else {
        return false;
    };
    names
        .split(|b| *b == b',')
        .any(|name| name.trim_ascii().eq_ignore_ascii_case(b"set-cookie"))
}

/// RFC 9111 section 5.2: delta-seconds in token or quoted form.
fn seconds(value: Value<'_>) -> Seconds {
    let digits = match value {
        Value::Token(digits) | Value::Quoted(digits) => digits,
        Value::Absent => return Seconds::Invalid,
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Seconds::Invalid;
    }
    // Section 1.2.2: an overflow counts as the greatest value a cache can hold.
    Seconds::Valid(
        std::str::from_utf8(digits)
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(u64::MAX),
    )
}

/// The lifetime Expires gives, against Date or the time of receipt.
struct Expiry {
    seconds: u64,
    invalid: bool,
    repeated: bool,
}

fn expiry(headers: &HeaderMap, now: i64) -> Option<Expiry> {
    let mut fields = headers.get_all("expires").iter();
    let first = fields.next()?;
    let repeated = fields.any(|field| field != first);
    let sent = headers
        .get_all("date")
        .iter()
        .next()
        .and_then(|field| date::parse(field.as_bytes()))
        .unwrap_or(now);
    // RFC 9111 section 5.3: a value that is not a date, such as 0, has expired.
    Some(match date::parse(first.as_bytes()) {
        Some(time) => Expiry {
            seconds: u64::try_from(time.saturating_sub(sent)).unwrap_or(0),
            invalid: false,
            repeated,
        },
        None => Expiry {
            seconds: 0,
            invalid: true,
            repeated,
        },
    })
}

#[derive(Default)]
struct Vary {
    all: bool,
    authorization: bool,
}

fn vary(headers: &HeaderMap, notes: &mut Directives) -> Vary {
    let mut vary = Vary::default();
    for field in headers.get_all("vary") {
        if !visible(field.as_bytes()) {
            notes.note(Note::Unreadable);
            continue;
        }
        for member in field.as_bytes().split(|b| *b == b',') {
            let member = member.trim_ascii();
            vary.all |= member == b"*";
            vary.authorization |= member.eq_ignore_ascii_case(b"authorization");
        }
    }
    vary
}

fn pragma_no_cache(headers: &HeaderMap) -> bool {
    headers.get_all("pragma").iter().any(|field| {
        field
            .as_bytes()
            .split(|b| *b == b',')
            .any(|member| member.trim_ascii().eq_ignore_ascii_case(b"no-cache"))
    })
}

/// How long a cache that keeps the response may use it without asking first.
struct Window {
    no_cache: bool,
    lifetime: Option<u64>,
    /// RFC 9111 section 4.2.4: no directive forbids serving it once stale.
    stale_allowed: bool,
    stale_while_revalidate: Option<u64>,
    stale_if_error: Option<u64>,
}

impl Window {
    fn reuse(self, notes: &mut Directives) -> Reuse {
        let stale = |seconds: Option<u64>| {
            if self.stale_allowed {
                seconds.unwrap_or(0)
            } else {
                0
            }
        };
        if stale(self.stale_if_error) > 0 {
            notes.note(Note::StaleIfError);
        }
        if self.no_cache {
            return Reuse::AfterCheck;
        }
        let Some(lifetime) = self.lifetime else {
            return Reuse::Heuristic;
        };
        let extra = stale(self.stale_while_revalidate);
        if extra > 0 {
            notes.note(Note::StaleWhileRevalidate);
        }
        match lifetime.saturating_add(extra) {
            0 => Reuse::AfterCheck,
            total => Reuse::Reuses(total.to_string()),
        }
    }
}

/// What decides how long a cache may keep the response, for a browser and for a cache
/// shared by many visitors.
struct Storage {
    no_store: bool,
    public: bool,
    must_revalidate: bool,
    /// RFC 9111 section 3: something lets any cache store the response.
    storable: bool,
    max_age: Option<u64>,
    s_maxage: Option<u64>,
    stale_while_revalidate: Option<u64>,
    stale_if_error: Option<u64>,
    expiry: Option<Expiry>,
    /// Whether a lifetime came from Expires.
    expires_used: bool,
    vary: Vary,
}

impl Storage {
    fn read(status: u16, headers: &HeaderMap, now: i64, read: &mut Directives) -> Self {
        let no_store_sent = read.has(Directive::NoStore);
        // RFC 9111 section 5.2.2.3: caches that know the status code ignore no-store.
        let no_store = no_store_sent && !read.has(Directive::MustUnderstand);
        if no_store_sent && !no_store {
            read.note(Note::MustUnderstand);
        }
        let public = read.has(Directive::Public);
        let max_age = read.lifetime(Directive::MaxAge);
        let expiry = expiry(headers, now);
        Self {
            no_store,
            public,
            must_revalidate: read.has(Directive::MustRevalidate),
            storable: public
                || expiry.is_some()
                || max_age.is_some()
                || HEURISTIC_STATUS.contains(&status),
            max_age,
            s_maxage: read.lifetime(Directive::SMaxage),
            stale_while_revalidate: read.lifetime(Directive::StaleWhileRevalidate),
            stale_if_error: read.lifetime(Directive::StaleIfError),
            expiry,
            expires_used: false,
            vary: vary(headers, read),
        }
    }

    /// How long a stored response is used: `lifetime`, or else what Expires gives.
    fn reuse(
        &mut self,
        lifetime: Option<u64>,
        stale_allowed: bool,
        read: &mut Directives,
    ) -> Reuse {
        let lifetime = lifetime.or_else(|| {
            self.expires_used |= self.expiry.is_some();
            self.expiry.as_ref().map(|expiry| expiry.seconds)
        });
        Window {
            no_cache: read.no_cache,
            lifetime,
            stale_allowed: stale_allowed && !read.no_cache && !self.must_revalidate,
            stale_while_revalidate: self.stale_while_revalidate,
            stale_if_error: self.stale_if_error,
        }
        .reuse(read)
    }

    fn browser(&mut self, read: &mut Directives) -> Reuse {
        if self.no_store || !(self.storable || read.has(Directive::Private)) {
            Reuse::NotStored
        } else if self.vary.all {
            Reuse::AfterCheck
        } else {
            self.reuse(self.max_age, true, read)
        }
    }

    fn shared(&mut self, token: bool, read: &mut Directives) -> Reuse {
        let s_maxage = self.s_maxage.is_some();
        // Section 3.5: a shared cache reuses a response to a request with
        // Authorization only when public, s-maxage or must-revalidate allows it.
        let refused = token && !(self.public || s_maxage || self.must_revalidate);
        if self.no_store || read.private || refused || !(self.storable || s_maxage) {
            Reuse::NotStored
        } else if self.vary.all {
            Reuse::AfterCheck
        } else if token && self.vary.authorization {
            Reuse::PerToken
        } else {
            let stale_allowed = !s_maxage && !read.has(Directive::ProxyRevalidate);
            self.reuse(self.s_maxage.or(self.max_age), stale_allowed, read)
        }
    }

    /// Notes what the reader should know about the headers that were used.
    fn note(&self, stored: bool, headers: &HeaderMap, read: &mut Directives) {
        if self.vary.all && stored {
            read.note(Note::VaryAll);
        }
        if self.expires_used
            && let Some(expiry) = &self.expiry
        {
            if expiry.invalid {
                read.note(Note::InvalidLifetime);
            }
            if expiry.repeated {
                read.note(Note::Repeated);
            }
        }
        if !self.no_store && pragma_no_cache(headers) {
            read.note(Note::Pragma);
        }
    }
}

/// How a shared cache reuses the cookie the response sets. Vary: Cookie does not help
/// here: the next visitor without a cookie matches the stored response that sets one.
fn cookie_reuse(shared: &Reuse, read: &Directives) -> Reuse {
    if read.private_cookie {
        Reuse::NotStored
    } else if read.no_cache_cookie && matches!(shared, Reuse::Heuristic | Reuse::Reuses(_)) {
        Reuse::AfterCheck
    } else {
        shared.clone()
    }
}

/// The policy, and whether no-store applies to it.
fn inspect(
    token: bool,
    sets_cookie: bool,
    status: u16,
    headers: &HeaderMap,
    now: i64,
) -> (CachePolicy, bool) {
    let mut read = Directives::read(headers);
    let mut storage = Storage::read(status, headers, now, &mut read);
    let browser = storage.browser(&mut read);
    let shared = storage.shared(token, &mut read);
    let shared_cookie = sets_cookie.then(|| cookie_reuse(&shared, &read));
    let stored = browser != Reuse::NotStored || shared != Reuse::NotStored;
    storage.note(stored, headers, &mut read);
    read.notes.sort_unstable();
    (
        CachePolicy {
            directives: read.order,
            other_directives: read.other,
            browser,
            shared,
            shared_cookie,
            notes: read.notes,
        },
        storage.no_store,
    )
}

/// Judges the policy only when something marks the response as one user's:
/// a request sent with a token, or else a cookie the final response sets.
/// Records the policy in every case.
pub(crate) fn evaluate(
    authentication: RequestAuthentication,
    status: u16,
    headers: &HeaderMap,
    sets_cookie: bool,
    settings: &mut ObservedSettings,
) -> Finding {
    evaluate_at(
        authentication,
        status,
        headers,
        sets_cookie,
        settings,
        date::now(),
    )
}

fn evaluate_at(
    authentication: RequestAuthentication,
    status: u16,
    headers: &HeaderMap,
    sets_cookie: bool,
    settings: &mut ObservedSettings,
    now: i64,
) -> Finding {
    let token = authentication == RequestAuthentication::Bearer;
    let (policy, no_store) = inspect(token, sets_cookie, status, headers, now);
    let (result, detail) = if token && matches!(status, 401 | 403) {
        (Status::NotApplicable, "detail.cacheRefused")
    } else if !token && policy.shared_cookie.is_none() {
        (Status::NotApplicable, "detail.cacheNoMarker")
    } else if status == 304 {
        // A cache would combine this metadata with a stored response.
        (Status::Review, "detail.notModified")
    } else if !token {
        // The cookie may only name a theme, and a CDN may add its own cookie
        // after its cache, so this never warns.
        match &policy.shared_cookie {
            Some(Reuse::Reuses(_) | Reuse::Heuristic) => {
                (Status::Review, "detail.cacheCookieShared")
            }
            Some(Reuse::AfterCheck | Reuse::PerToken) => (Status::Review, "detail.cacheCookieCopy"),
            Some(Reuse::NotStored) | None => (Status::Pass, "detail.cacheCookieNotShared"),
        }
    } else {
        match (&policy.shared, &policy.browser) {
            (Reuse::Reuses(_) | Reuse::Heuristic, _) => (Status::Warning, "detail.cacheShared"),
            (Reuse::PerToken | Reuse::AfterCheck, _) => (Status::Review, "detail.cacheSharedCopy"),
            (Reuse::NotStored, Reuse::NotStored) if no_store => {
                (Status::Pass, "detail.cacheNoStore")
            }
            (Reuse::NotStored, Reuse::NotStored) => (Status::Pass, "detail.cacheNotStorable"),
            (Reuse::NotStored, _) => (Status::Review, "detail.cacheBrowser"),
        }
    };
    settings.cache = Some(policy);
    finding("cache", result, detail)
}
