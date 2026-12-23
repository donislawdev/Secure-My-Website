//! Whether the policies of a page let its own scripts and stylesheets load
//! (CSP3, "Does element match source list for type and source" and "Does url
//! match expression in origin with redirect count").
//!
//! Only what the HTML names is judged, never scripts that other scripts add.
//! When the answer depends on something this check cannot see, such as the hash
//! of an inline script, the element counts as uncertain and never as blocked:
//! a wrong "blocked" would send someone to fix a policy that works.

use crate::http_entry::MAX_ADDRESS_BYTES;
use crate::page::{CodeItem, CodeKind, CspLoad, MAX_ORIGINS, ResourceKind, keep};
use http::HeaderMap;
use reqwest::Url;

/// Policies judged per header, as the CSP check allows.
const MAX_POLICIES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Allowed,
    Uncertain,
    Blocked,
}

/// `meta` holds the content of the CSP meta elements, in page order. `upgrades`
/// is true when an enforced policy declares upgrade-insecure-requests, and
/// `assessable` false when the CSP check could not read the policies.
pub(in crate::rules) fn page_load(
    headers: &HeaderMap,
    meta: &[String],
    code: &[CodeItem],
    more: bool,
    page: &Url,
    upgrades: bool,
    assessable: bool,
) -> CspLoad {
    let mut load = CspLoad {
        found: u32::try_from(code.len()).unwrap_or(u32::MAX),
        more,
        ..CspLoad::default()
    };
    origins(code, &mut load);
    if !assessable {
        return load;
    }
    let enforced = policies(headers, "content-security-policy");
    let meta: Vec<Lists> = meta
        .iter()
        .take(MAX_POLICIES)
        .map(|value| Lists::read(value))
        .collect();
    let report_only = policies(headers, "content-security-policy-report-only");
    for item in code {
        let url = item.url.as_ref().map(|url| upgraded(url, upgrades));
        let judge = |lists: &Lists| {
            lists.of(item.kind).map_or(Verdict::Allowed, |list| {
                list.verdict(item, url.as_ref(), page)
            })
        };
        let applying = usize::try_from(item.meta_before).unwrap_or(usize::MAX);
        let verdict = enforced
            .iter()
            .chain(meta.iter().take(applying))
            .map(judge)
            .max()
            .unwrap_or(Verdict::Allowed);
        let kind = match item.kind {
            CodeKind::Script => ResourceKind::Script,
            CodeKind::Style => ResourceKind::Style,
        };
        match verdict {
            Verdict::Blocked => {
                load.blocked = load.blocked.saturating_add(1);
                match &item.url {
                    None => load.inline_blocked = load.inline_blocked.saturating_add(1),
                    Some(url) => keep(&mut load.blocked_examples, kind, url),
                }
            }
            Verdict::Uncertain => load.uncertain = load.uncertain.saturating_add(1),
            Verdict::Allowed => {
                if report_only
                    .iter()
                    .any(|lists| judge(lists) == Verdict::Blocked)
                {
                    load.report_only = load.report_only.saturating_add(1);
                    if let Some(url) = &item.url {
                        keep(&mut load.report_only_examples, kind, url);
                    }
                }
            }
        }
    }
    load
}

/// Distinct origins of the scripts, and of the stylesheets, with their counts.
fn origins(code: &[CodeItem], load: &mut CspLoad) {
    let mut seen: [Vec<String>; 2] = [Vec::new(), Vec::new()];
    for item in code {
        let Some(url) = &item.url else { continue };
        let origin = url.origin().ascii_serialization();
        let list = &mut seen[usize::from(item.kind == CodeKind::Style)];
        if origin.len() <= MAX_ADDRESS_BYTES && !list.contains(&origin) {
            list.push(origin);
        }
    }
    let [scripts, styles] = seen;
    load.script_origin_count = u32::try_from(scripts.len()).unwrap_or(u32::MAX);
    load.style_origin_count = u32::try_from(styles.len()).unwrap_or(u32::MAX);
    load.script_origins = scripts.into_iter().take(MAX_ORIGINS).collect();
    load.style_origins = styles.into_iter().take(MAX_ORIGINS).collect();
}

/// Browsers request an http address over https before the CSP check when an
/// enforced policy declares upgrade-insecure-requests.
fn upgraded(url: &Url, upgrades: bool) -> Url {
    let mut url = url.clone();
    if upgrades && url.scheme() == "http" {
        let _ = url.set_scheme("https");
    }
    url
}

fn policies<'a>(headers: &'a HeaderMap, name: &str) -> Vec<Lists<'a>> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .take(MAX_POLICIES)
        .map(Lists::read)
        .collect()
}

/// The source lists one policy uses for script and style elements.
struct Lists<'a> {
    script: Option<SourceList<'a>>,
    style: Option<SourceList<'a>>,
}

impl<'a> Lists<'a> {
    fn read(policy: &'a str) -> Self {
        // The first directive of a name counts. Browsers ignore repeats.
        let mut found: [Option<&str>; 6] = [None; 6];
        const NAMES: [&str; 6] = [
            "script-src-elem",
            "script-src",
            "style-src-elem",
            "style-src",
            "default-src",
            "",
        ];
        for directive in policy.split(';') {
            let directive = directive.trim_ascii();
            let (name, value) = directive
                .split_once(|c: char| c.is_ascii_whitespace())
                .unwrap_or((directive, ""));
            if let Some(index) = NAMES[..5]
                .iter()
                .position(|known| name.eq_ignore_ascii_case(known))
                && found[index].is_none()
            {
                found[index] = Some(value);
            }
        }
        let [script_elem, script, style_elem, style, default, _] = found;
        Self {
            script: script_elem
                .or(script)
                .or(default)
                .map(|value| SourceList::read(value, true)),
            style: style_elem
                .or(style)
                .or(default)
                .map(|value| SourceList::read(value, false)),
        }
    }

    fn of(&self, kind: CodeKind) -> Option<&SourceList<'a>> {
        match kind {
            CodeKind::Script => self.script.as_ref(),
            CodeKind::Style => self.style.as_ref(),
        }
    }
}

/// Read once per policy, because a page can hold a thousand scripts and a policy
/// thousands of sources.
struct SourceList<'a> {
    nonces: Vec<&'a str>,
    sources: Vec<Source<'a>>,
    unsafe_inline: bool,
    nonce_or_hash: bool,
    hashes: bool,
    /// Only for scripts.
    strict_dynamic: bool,
}

impl<'a> SourceList<'a> {
    fn read(value: &'a str, script: bool) -> Self {
        let tokens = || value.split_ascii_whitespace();
        let keyword = |name: &str| tokens().any(|token| token.eq_ignore_ascii_case(name));
        let prefixed = |prefixes: &[&str]| {
            tokens().any(|token| {
                prefixes.iter().any(|prefix| {
                    token
                        .get(..prefix.len())
                        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
                })
            })
        };
        let hashes = prefixed(&["'sha256-", "'sha384-", "'sha512-"]);
        Self {
            nonces: tokens().filter_map(nonce_of).collect(),
            sources: tokens().filter_map(Source::read).collect(),
            unsafe_inline: keyword("'unsafe-inline'"),
            nonce_or_hash: hashes || prefixed(&["'nonce-"]),
            hashes,
            strict_dynamic: script && keyword("'strict-dynamic'"),
        }
    }

    fn verdict(&self, item: &CodeItem, url: Option<&Url>, page: &Url) -> Verdict {
        if item.uncertain {
            return Verdict::Uncertain;
        }
        if let Some(nonce) = &item.nonce
            && self.nonces.contains(&nonce.as_str())
        {
            return Verdict::Allowed;
        }
        let Some(url) = url else {
            // CSP3 "Does a source list allow all inline behavior".
            return if self.unsafe_inline && !self.nonce_or_hash && !self.strict_dynamic {
                Verdict::Allowed
            } else if self.hashes {
                Verdict::Uncertain
            } else {
                Verdict::Blocked
            };
        };
        // With strict-dynamic, browsers ignore host and scheme sources and 'self'.
        if !self.strict_dynamic {
            let mut uncertain = false;
            for source in &self.sources {
                match source.matches(url, page) {
                    Some(true) => return Verdict::Allowed,
                    Some(false) => {}
                    None => uncertain = true,
                }
            }
            if uncertain {
                return Verdict::Uncertain;
            }
        }
        // A hash can allow an external script that carries the same integrity.
        if self.hashes && item.kind == CodeKind::Script {
            Verdict::Uncertain
        } else {
            Verdict::Blocked
        }
    }
}

/// The value of a nonce source.
fn nonce_of(token: &str) -> Option<&str> {
    let start = token.get(..7)?;
    if !start.eq_ignore_ascii_case("'nonce-") {
        return None;
    }
    token[7..]
        .strip_suffix('\'')
        .filter(|nonce| !nonce.is_empty())
}

/// A source expression that can match an address.
enum Source<'a> {
    Any,
    OwnOrigin,
    Scheme(&'a str),
    Host(HostPattern<'a>),
}

struct HostPattern<'a> {
    scheme: Option<&'a str>,
    host: Host<'a>,
    port: Port,
    path: &'a str,
}

enum Host<'a> {
    Any,
    Under(&'a str),
    Exactly(&'a str),
}

enum Port {
    /// The one of the scheme.
    Unnamed,
    Any,
    Number(u16),
}

impl<'a> Source<'a> {
    /// None for a keyword, a nonce, a hash and anything browsers ignore.
    fn read(token: &'a str) -> Option<Self> {
        if token == "*" {
            return Some(Self::Any);
        }
        if token.eq_ignore_ascii_case("'self'") {
            return Some(Self::OwnOrigin);
        }
        if token.starts_with('\'') {
            return None;
        }
        if let Some(scheme) = token.strip_suffix(':')
            && is_scheme(scheme)
        {
            return Some(Self::Scheme(scheme));
        }
        HostPattern::read(token).map(Self::Host)
    }

    /// Whether the source matches the address, or None when that depends on something
    /// not compared here.
    fn matches(&self, url: &Url, page: &Url) -> Option<bool> {
        match self {
            // The address is http or https, which a lone asterisk covers.
            Self::Any => Some(true),
            Self::OwnOrigin => Some(same_self(url, page)),
            Self::Scheme(scheme) => Some(scheme_matches(scheme, url.scheme())),
            Self::Host(source) => source.matches(url, page),
        }
    }
}

impl<'a> HostPattern<'a> {
    fn read(token: &'a str) -> Option<Self> {
        let (scheme, rest) = match token.split_once("://") {
            Some((scheme, rest)) if is_scheme(scheme) => (Some(scheme), rest),
            Some(_) => return None,
            None => (None, token),
        };
        let (host, rest) = rest.split_at(rest.find([':', '/']).unwrap_or(rest.len()));
        let (port, path) = match rest.strip_prefix(':') {
            Some(rest) => {
                let (port, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                let port = match port {
                    "*" => Port::Any,
                    number => Port::Number(number.parse().ok()?),
                };
                (port, path)
            }
            None => (Port::Unnamed, rest),
        };
        Some(Self {
            scheme,
            host: Host::read(host)?,
            port,
            path,
        })
    }

    fn matches(&self, url: &Url, page: &Url) -> Option<bool> {
        // The host first: it alone rules out nearly every source of a long list.
        let applies = url.host_str().is_some_and(|host| self.host.matches(host))
            && self.port.matches(url)
            && scheme_matches(self.scheme.unwrap_or(page.scheme()), url.scheme());
        if !applies {
            return Some(false);
        }
        if self.path.is_empty() {
            return Some(true);
        }
        // Both sides would need percent-decoding first.
        if self.path.contains('%') || url.path().contains('%') {
            return None;
        }
        Some(if self.path.ends_with('/') {
            url.path().starts_with(self.path)
        } else {
            url.path() == self.path
        })
    }
}

impl<'a> Host<'a> {
    fn read(host: &'a str) -> Option<Self> {
        if host == "*" {
            return Some(Self::Any);
        }
        let parent = host.strip_prefix("*.");
        let name = parent.unwrap_or(host);
        let known = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
        if name.is_empty() || !name.bytes().all(known) {
            return None;
        }
        let name = name.trim_end_matches('.');
        Some(if parent.is_some() {
            Self::Under(name)
        } else {
            Self::Exactly(name)
        })
    }

    fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        match self {
            Self::Any => true,
            Self::Exactly(name) => host.eq_ignore_ascii_case(name),
            Self::Under(name) => host
                .len()
                .checked_sub(name.len())
                .and_then(|start| host.split_at_checked(start))
                .is_some_and(|(start, end)| {
                    start.len() > 1 && start.ends_with('.') && end.eq_ignore_ascii_case(name)
                }),
        }
    }
}

impl Port {
    fn matches(&self, url: &Url) -> bool {
        match self {
            Self::Unnamed => url.port().is_none(),
            Self::Any => true,
            Self::Number(number) => {
                let port = url.port_or_known_default();
                Some(*number) == port
                    || (*number == 80 && url.scheme() == "https" && port == Some(443))
            }
        }
    }
}

/// The origin of the page, or the same host upgraded from http to https.
fn same_self(url: &Url, page: &Url) -> bool {
    if url.host_str() != page.host_str() {
        return false;
    }
    (url.scheme() == page.scheme() && url.port_or_known_default() == page.port_or_known_default())
        || (page.scheme() == "http"
            && url.scheme() == "https"
            && url.port().is_none()
            && page.port().is_none())
}

/// http: also matches https addresses, the upgrade browsers allow.
fn scheme_matches(expression: &str, scheme: &str) -> bool {
    expression.eq_ignore_ascii_case(scheme)
        || (expression.eq_ignore_ascii_case("http") && scheme == "https")
}

fn is_scheme(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::{Source, SourceList, Verdict, page_load};
    use crate::page::{CodeItem, CodeKind};
    use http::{HeaderMap, HeaderValue};
    use reqwest::Url;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    fn matches(token: &str, url: &Url, page: &Url) -> Option<bool> {
        Source::read(token).map_or(Some(false), |source| source.matches(url, page))
    }

    #[test]
    fn source_expressions_match_as_csp3_says() {
        let page = url("https://shop.test/");
        let cases = [
            ("*", "https://cdn.test/a.js", Some(true)),
            ("'self'", "https://shop.test/a.js", Some(true)),
            ("'SELF'", "https://shop.test:8443/a.js", Some(false)),
            ("'self'", "https://www.shop.test/a.js", Some(false)),
            ("https:", "https://cdn.test/a.js", Some(true)),
            ("http:", "https://cdn.test/a.js", Some(true)),
            ("https:", "http://cdn.test/a.js", Some(false)),
            ("cdn.test", "https://cdn.test/a.js", Some(true)),
            ("cdn.test", "http://cdn.test/a.js", Some(false)),
            ("CDN.test", "https://cdn.test/a.js", Some(true)),
            ("https://cdn.test", "https://cdn.test/a.js", Some(true)),
            ("http://cdn.test", "https://cdn.test/a.js", Some(true)),
            ("*.cdn.test", "https://a.cdn.test/x.js", Some(true)),
            ("*.cdn.test", "https://cdn.test/x.js", Some(false)),
            ("*.cdn.test", "https://evilcdn.test/x.js", Some(false)),
            ("cdn.test", "https://cdn.test:8443/a.js", Some(false)),
            ("cdn.test:8443", "https://cdn.test:8443/a.js", Some(true)),
            ("cdn.test:*", "https://cdn.test:8443/a.js", Some(true)),
            ("http://cdn.test:80", "https://cdn.test/a.js", Some(true)),
            ("cdn.test/lib/", "https://cdn.test/lib/a.js", Some(true)),
            ("cdn.test/lib/", "https://cdn.test/other/a.js", Some(false)),
            ("cdn.test/lib/a.js", "https://cdn.test/lib/a.js", Some(true)),
            (
                "cdn.test/lib/a.js",
                "https://cdn.test/lib/b.js",
                Some(false),
            ),
            ("cdn.test/l%69b/", "https://cdn.test/lib/a.js", None),
            ("'unsafe-inline'", "https://cdn.test/a.js", Some(false)),
            ("'nonce-abc'", "https://cdn.test/a.js", Some(false)),
            ("c*n.test", "https://cdn.test/a.js", Some(false)),
            ("HTTPS://*.CDN.test", "https://a.cdn.test/x.js", Some(true)),
            ("HTTP:", "https://cdn.test/a.js", Some(true)),
            ("*.cdn.test", "https://.cdn.test/x.js", Some(false)),
            ("cdn.test.", "https://cdn.test/a.js", Some(true)),
            ("cdn.test", "https://cdn.test./a.js", Some(true)),
            ("*.", "https://cdn.test/a.js", Some(false)),
            ("*..", "https://cdn.test/a.js", Some(false)),
            ("cdn.test:x", "https://cdn.test/a.js", Some(false)),
            ("cdn.test:99999", "https://cdn.test/a.js", Some(false)),
            ("*:8443", "https://cdn.test:8443/a.js", Some(true)),
            ("1:://cdn.test", "https://cdn.test/a.js", Some(false)),
            ("data:", "https://cdn.test/a.js", Some(false)),
        ];
        for (source, address, expected) in cases {
            assert_eq!(
                matches(source, &url(address), &page),
                expected,
                "{source} {address}"
            );
        }
        // Without a scheme, an http page also allows the https upgrade.
        assert_eq!(
            matches(
                "cdn.test",
                &url("https://cdn.test/"),
                &url("http://shop.test/")
            ),
            Some(true)
        );
        assert_eq!(
            matches(
                "'self'",
                &url("https://shop.test/"),
                &url("http://shop.test/")
            ),
            Some(true)
        );
    }

    fn item(kind: CodeKind, address: Option<&str>, nonce: Option<&str>) -> CodeItem {
        CodeItem {
            kind,
            url: address.map(url),
            nonce: nonce.map(str::to_owned),
            meta_before: 0,
            uncertain: false,
            checked: false,
        }
    }

    #[test]
    fn nonces_inline_text_hashes_and_strict_dynamic_decide_as_browsers_do() {
        let page = url("https://shop.test/");
        let verdict = |list: &str, script: bool, item: CodeItem| {
            SourceList::read(list, script).verdict(&item, item.url.as_ref(), &page)
        };
        let inline = |nonce| item(CodeKind::Script, None, nonce);
        let external = |nonce| item(CodeKind::Script, Some("https://cdn.test/a.js"), nonce);
        use Verdict::{Allowed, Blocked, Uncertain};
        let cases = [
            ("'self'", inline(None), Blocked),
            ("'unsafe-inline'", inline(None), Allowed),
            ("'unsafe-inline' 'nonce-abc'", inline(None), Blocked),
            ("'unsafe-inline' 'nonce-abc'", inline(Some("abc")), Allowed),
            ("'NONCE-abc'", inline(Some("abc")), Allowed),
            ("'nonce-abc'", inline(Some("ABC")), Blocked),
            ("'nonce-abc", inline(Some("abc")), Blocked),
            ("'nonce-'", inline(Some("")), Blocked),
            ("'unsafe-inline' 'sha256-x'", inline(None), Uncertain),
            ("'unsafe-inline' 'strict-dynamic'", inline(None), Blocked),
            ("cdn.test", external(None), Allowed),
            ("cdn.test 'strict-dynamic'", external(None), Blocked),
            (
                "cdn.test 'strict-dynamic' 'nonce-n'",
                external(Some("n")),
                Allowed,
            ),
            ("'strict-dynamic' 'sha256-x'", external(None), Uncertain),
            ("'self'", external(None), Blocked),
            ("'self' 'sha256-x'", external(None), Uncertain),
            ("'none'", external(None), Blocked),
        ];
        for (list, item, expected) in cases {
            assert_eq!(
                verdict(list, true, item.clone()),
                expected,
                "{list} {item:?}"
            );
        }
        // strict-dynamic and hashes of external files do not apply to stylesheets.
        let style = item(CodeKind::Style, Some("https://cdn.test/a.css"), None);
        assert_eq!(
            verdict("cdn.test 'strict-dynamic'", false, style.clone()),
            Allowed
        );
        assert_eq!(verdict("'self' 'sha256-x'", false, style), Blocked);
        let mut long = inline(None);
        long.uncertain = true;
        assert_eq!(verdict("'unsafe-inline'", true, long), Uncertain);
    }

    #[test]
    fn every_policy_must_allow_and_meta_policies_cover_what_follows_them() {
        let page = url("https://shop.test/");
        let mut headers = HeaderMap::new();
        // Two enforced policies in one header: both must allow.
        headers.append(
            "content-security-policy",
            HeaderValue::from_static(
                "script-src 'self' cdn.test 'unsafe-inline'; style-src 'self', script-src 'self' cdn.test 'unsafe-inline' other.test",
            ),
        );
        headers.append(
            "content-security-policy-report-only",
            HeaderValue::from_static("script-src 'self' 'unsafe-inline'"),
        );
        let meta = ["script-src 'self'".to_owned()];
        let after = |mut item: CodeItem| {
            item.meta_before = 1;
            item
        };
        let code = [
            item(CodeKind::Script, Some("https://cdn.test/a.js"), None),
            item(CodeKind::Script, Some("http://shop.test/own.js"), None),
            item(CodeKind::Style, Some("https://fonts.test/f.css"), None),
            item(CodeKind::Style, Some("https://shop.test/s.css"), None),
            item(CodeKind::Script, None, None),
            after(item(CodeKind::Script, None, None)),
            after(item(CodeKind::Script, Some("https://cdn.test/c.js"), None)),
            item(CodeKind::Script, Some("https://other.test/b.js"), None),
        ];
        let load = page_load(&headers, &meta, &code, false, &page, true, true);
        // a.js: both enforced policies allow it, Report-Only would block it.
        // own.js: upgraded to https, then 'self'. f.css: style-src 'self' blocks it.
        // The inline script before the meta element runs, the one after it does not,
        // and the meta policy blocks c.js from the same host as a.js.
        // b.js: the first policy does not list other.test.
        assert_eq!(
            (
                load.found,
                load.blocked,
                load.inline_blocked,
                load.report_only,
                load.uncertain
            ),
            (8, 4, 1, 1, 0)
        );
        let blocked: Vec<_> = load
            .blocked_examples
            .iter()
            .map(|e| e.address.as_str())
            .collect();
        assert_eq!(
            blocked,
            [
                "https://fonts.test/f.css",
                "https://cdn.test/c.js",
                "https://other.test/b.js"
            ]
        );
        assert_eq!(
            load.report_only_examples[0].address,
            "https://cdn.test/a.js"
        );
        assert_eq!(
            load.script_origins,
            ["https://cdn.test", "http://shop.test", "https://other.test"]
        );
        assert_eq!(
            load.style_origins,
            ["https://fonts.test", "https://shop.test"]
        );
        assert!(load.valid());
        // Policies the CSP check could not read are not judged.
        let load = page_load(&headers, &meta, &code, true, &page, true, false);
        assert_eq!((load.found, load.blocked, load.more), (8, 0, true));
    }
}
