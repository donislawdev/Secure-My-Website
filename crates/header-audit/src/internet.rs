//! Which IP addresses are places on the internet. An address in a DNS record is chosen by
//! whoever runs the domain and can point into the network of this computer.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The space given out for the internet (2000::/3) without the addresses set aside for
/// examples (RFC 3849, RFC 9637).
pub(crate) fn holds_v6(address: &Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();
    first & 0xE000 == 0x2000
        && (first, second) != (0x2001, 0x0DB8)
        && !(first == 0x3FFF && second < 0x1000)
}

/// Every address without those of the IANA special-purpose registry.
/// https://www.iana.org/assignments/iana-ipv4-special-registry/
pub(crate) fn holds_v4(address: &Ipv4Addr) -> bool {
    !matches!(
        address.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

#[cfg(test)]
mod tests {
    use super::{holds_v4, holds_v6};

    #[test]
    fn an_ipv4_address_of_a_home_or_an_example_is_not_on_the_internet() {
        for (text, expected) in [
            ("1.1.1.1", true),
            ("100.63.255.255", true),
            ("100.64.0.1", false),
            ("100.128.0.1", true),
            ("172.15.0.1", true),
            ("172.16.0.1", false),
            ("172.32.0.1", true),
            ("192.0.1.1", true),
            ("192.0.2.1", false),
            ("198.17.0.1", true),
            ("198.19.0.1", false),
            ("223.255.255.255", true),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("0.0.0.0", false),
            ("10.0.0.1", false),
            ("127.0.0.1", false),
            ("169.254.169.254", false),
            ("192.168.1.1", false),
            ("203.0.113.9", false),
        ] {
            assert_eq!(holds_v4(&text.parse().unwrap()), expected, "{text}");
        }
    }

    #[test]
    fn an_ipv6_address_is_on_the_internet_only_in_the_space_given_out_for_it() {
        for (text, expected) in [
            ("2606:4700::1", true),
            ("3fff:1000::1", true),
            ("2001:db9::1", true),
            ("2001:db8::1", false),
            ("3fff:fff::1", false),
            ("::1", false),
            ("::", false),
            ("fe80::1", false),
            ("fd12:3456::1", false),
            ("::ffff:192.0.2.1", false),
            ("ff02::1", false),
        ] {
            assert_eq!(holds_v6(&text.parse().unwrap()), expected, "{text}");
        }
    }
}
