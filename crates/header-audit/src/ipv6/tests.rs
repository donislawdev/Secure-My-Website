use super::{Connection, Ipv6, Ipv6End, accepts, asked_about, is_on_the_internet, look_up};
use crate::dns::Answer;
use reqwest::Url;
use std::{
    io::ErrorKind,
    net::{Ipv6Addr, TcpListener},
};

fn address(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

/// What the check says when the DNS gives `answer`, and the addresses it connected to.
fn found(answer: &[&str]) -> (Ipv6End, Vec<Ipv6Addr>) {
    let mut tried = Vec::new();
    let found = look_up(
        &Url::parse("https://shop.dev/").unwrap(),
        |host| {
            assert_eq!(host, "shop.dev");
            Answer::Records(answer.iter().map(|one| address(one)).collect())
        },
        |addresses| {
            tried = addresses.to_vec();
            Connection::Accepted
        },
    );
    assert!(found.valid(), "{found:?}");
    let saved = serde_json::to_string(&found).unwrap();
    assert_eq!(serde_json::from_str::<Ipv6>(&saved).unwrap(), found);
    (found.end, tried)
}

#[test]
fn only_addresses_of_the_internet_are_connected_to() {
    let (end, tried) = found(&["2606:4700::2", "fd00::1", "2606:4700::1", "2606:4700::1"]);
    let internet = [address("2606:4700::1"), address("2606:4700::2")];
    assert_eq!(tried, internet);
    let addresses = vec![address("fd00::1"), internet[0], internet[1]];
    let expected = Ipv6End::Found {
        addresses,
        count: 3,
        connection: Connection::Accepted,
    };
    assert_eq!(end, expected);

    let (end, tried) = found(&["::1"]);
    assert!(tried.is_empty());
    let expected = Ipv6End::Found {
        addresses: vec![address("::1")],
        count: 1,
        connection: Connection::NotTried,
    };
    assert_eq!(end, expected);
}

/// A report keeps a few addresses. The ones that cannot work are among them.
#[test]
fn an_address_that_cannot_work_is_never_left_out() {
    let many: Vec<_> = (1..=9).map(|last| format!("2606:4700::{last}")).collect();
    let mut answer: Vec<_> = many.iter().map(String::as_str).collect();
    answer.push("fe80::1");
    let (
        Ipv6End::Found {
            addresses, count, ..
        },
        _,
    ) = found(&answer)
    else {
        panic!("{answer:?}");
    };
    assert_eq!((addresses.len(), count), (5, 10));
    assert_eq!(addresses[0], address("fe80::1"));
}

#[test]
fn an_address_made_up_by_the_network_is_not_one_of_the_site() {
    assert_eq!(found(&["64:ff9b::c000:201"]).0, Ipv6End::Missing {});
}

#[test]
fn an_address_is_on_the_internet_only_in_the_space_given_out_for_it() {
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
        assert_eq!(is_on_the_internet(&address(text)), expected, "{text}");
    }
}

#[test]
fn nothing_is_connected_to_without_an_address() {
    let ask = |text: &str, answer: Answer<Ipv6Addr>| {
        let url = Url::parse(text).unwrap();
        look_up(&url, |_| answer, |_| panic!("connected")).end
    };
    assert_eq!(ask("https://shop.dev/", Answer::Empty), Ipv6End::Missing {});
    assert_eq!(
        ask("https://shop.dev/", Answer::Unknown),
        Ipv6End::NoAnswer {}
    );
    for private in ["https://[::1]/", "https://127.0.0.1/", "http://intranet/"] {
        let url = Url::parse(private).unwrap();
        let found = look_up(&url, |_| panic!("asked"), |_| panic!("connected"));
        assert_eq!(found.end, Ipv6End::NotPublic {}, "{private}");
    }
}

#[test]
fn a_scan_asks_once_for_each_host_and_port() {
    let name = |text: &str| asked_about(&Url::parse(text).unwrap());
    assert_eq!(name("https://shop.dev/a"), "shop.dev:443");
    assert_eq!(name("http://shop.dev/"), "shop.dev:80");
    assert_eq!(name("https://shop.dev:8443/"), "shop.dev:8443");
}

#[test]
fn a_connection_tells_an_open_port_from_a_closed_one() {
    let here = [Ipv6Addr::LOCALHOST];
    let listener = match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(listener) => listener,
        // A computer with IPv6 switched off has not even this address.
        Err(error) => {
            assert_ne!(error.kind(), ErrorKind::PermissionDenied, "{error}");
            return;
        }
    };
    let port = listener.local_addr().unwrap().port();
    assert!(accepts(&here, port));
    drop(listener);
    assert!(!accepts(&here, port));
}

#[test]
fn a_saved_check_that_contradicts_itself_is_refused() {
    let of = |texts: &[&str], count, connection| Ipv6End::Found {
        addresses: texts.iter().map(|one| address(one)).collect(),
        count,
        connection,
    };
    for end in [
        of(&[], 0, Connection::NotTried),
        of(&["2606:4700::1", "2606:4700::2"], 1, Connection::NotTried),
        of(&["2606:4700::1"; 6], 6, Connection::Failed),
    ] {
        let saved = Ipv6 {
            host: "shop.dev".into(),
            end,
        };
        assert!(!saved.valid(), "{saved:?}");
    }
    let extra = r#"{"host":"shop.dev","end":{"kind":"missing","more":1}}"#;
    assert!(serde_json::from_str::<Ipv6>(extra).is_err());
}
