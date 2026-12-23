//! Names in the DNS: which hosts are public, their parent domains, and the domain
//! somebody registered.

use reqwest::Url;

/// Longest name in the DNS as text.
pub(crate) const MAX_NAME_BYTES: usize = 253;

/// Longest part of a name between two dots.
const MAX_LABEL_BYTES: usize = 63;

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

/// Whether a host can have an address at all. In the DNS no part of a name is empty, so
/// `shop..example` is a typing mistake. A full name may end with one dot.
pub(crate) fn can_exist(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    name.len() <= MAX_NAME_BYTES
        && name
            .split('.')
            .all(|label| (1..=MAX_LABEL_BYTES).contains(&label.len()))
}

/// The host of `origin` without the dot a full name may end with.
pub(crate) fn host(origin: &Url) -> String {
    let host = origin.host_str().unwrap_or_default();
    host.trim_end_matches('.').to_owned()
}

/// Whether the DNS of the internet can know the host. An IP address or a name used only
/// inside a network is not asked about.
pub(crate) fn is_public(origin: &Url) -> bool {
    let host = host(origin);
    origin.domain().is_some()
        && host.contains('.')
        && !PRIVATE_SUFFIXES.iter().any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
}

/// The host, then each parent domain up to the top-level one.
pub(crate) fn levels(host: &str) -> Vec<String> {
    let parents = host.match_indices('.').map(|(at, _)| &host[at + 1..]);
    std::iter::once(host)
        .chain(parents)
        .map(str::to_owned)
        .collect()
}

/// The domain a host belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Registered {
    pub(crate) domain: String,
    /// The name many unrelated sites share, when the domain is one of them. Whoever runs
    /// `shop.github.io` cannot add records to its DNS.
    pub(crate) shared_suffix: Option<String>,
}

/// The domain somebody registered, such as `example.co.uk` for `www.example.co.uk`. A
/// host that is a public suffix itself, such as `gov.uk`, stands for itself.
pub(crate) fn registered(host: &str) -> Registered {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let Some(domain) = psl::domain(host.as_bytes()) else {
        return Registered {
            domain: host.to_owned(),
            shared_suffix: None,
        };
    };
    let suffix = domain.suffix();
    Registered {
        domain: text(domain.as_bytes()),
        shared_suffix: (suffix.typ() == Some(psl::Type::Private)).then(|| text(suffix.as_bytes())),
    }
}

/// The name the checks of a registered domain are about, so a scan asks once for each.
pub(crate) fn domain_of(origin: &Url) -> String {
    let host = host(origin);
    if is_public(origin) {
        registered(&host).domain
    } else {
        host
    }
}

pub(crate) fn is_label(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub(crate) fn is_host_name(text: &str) -> bool {
    text.len() <= MAX_NAME_BYTES && text.split('.').all(is_label)
}

/// A name a saved report may hold. One with an underscore is no host name by the rules,
/// and works all the same.
pub(crate) fn is_saved_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_NAME_BYTES
        && text.bytes().all(|byte| byte.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::{Registered, is_public, registered};
    use crate::parse_target;
    use reqwest::Url;

    #[test]
    fn an_address_whose_host_cannot_exist_is_refused() {
        let part = "a".repeat(63);
        let name = |last: usize| [&*part, &*part, &*part, &part[..last]].join(".");
        for host in [
            "shop.example",
            "shop.example.",
            "localhost",
            "192.0.2.1",
            "[::1]",
        ] {
            assert!(parse_target(host).is_ok(), "{host}");
        }
        assert!(parse_target(&name(61)).is_ok());
        let long = [name(62), format!("{part}a.example")];
        let empty = [
            ".",
            "..",
            "shop..example",
            ".shop.example",
            "shop.example..",
        ];
        for host in empty.into_iter().chain(long.iter().map(String::as_str)) {
            assert!(parse_target(host).is_err(), "{host}");
        }
    }

    #[test]
    fn the_registered_domain_follows_the_public_suffix_list() {
        for (host, domain, shared_suffix) in [
            ("example.com", "example.com", None),
            ("www.shop.example.com", "example.com", None),
            ("www.example.co.uk", "example.co.uk", None),
            ("www.gov.uk", "www.gov.uk", None),
            ("gov.uk", "gov.uk", None),
            ("octo.github.io", "octo.github.io", Some("github.io")),
            ("www.octo.github.io", "octo.github.io", Some("github.io")),
            ("github.io", "github.io", None),
            // A top-level name the list does not know yet.
            ("www.example.brandnewtld", "example.brandnewtld", None),
        ] {
            let expected = Registered {
                domain: domain.to_owned(),
                shared_suffix: shared_suffix.map(str::to_owned),
            };
            assert_eq!(registered(host), expected, "{host}");
        }
    }

    #[test]
    fn names_of_a_private_network_and_ip_addresses_are_not_public() {
        for (address, public) in [
            ("https://shop.example.com/", true),
            ("https://shop.example.com./", true),
            ("https://latest.com/", true),
            ("https://1.1.1.1/", false),
            ("https://[::1]/", false),
            ("https://localhost/", false),
            ("https://intranet/", false),
            ("https://printer.local/", false),
            ("https://shop.test/", false),
            ("https://a.home.arpa/", false),
        ] {
            let origin = Url::parse(address).unwrap();
            assert_eq!(is_public(&origin), public, "{address}");
        }
    }
}
