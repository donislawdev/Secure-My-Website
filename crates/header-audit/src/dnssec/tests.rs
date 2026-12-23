use super::{Dnssec, DnssecEnd, key_number, look_up};
use crate::{
    dns::{Answer, Kind},
    text::Language,
};
use reqwest::Url;

/// The key of `dskey.example.com` in RFC 4034 section 5.4, whose number is 60485.
const KEY: &str = "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==";

fn decoded(text: &str) -> Vec<u8> {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::new();
    let (mut held, mut bits) = (0_u32, 0);
    for letter in text.bytes().filter(|letter| *letter != b'=') {
        let value = LETTERS.iter().position(|one| *one == letter).unwrap();
        held = held << 6 | u32::try_from(value).unwrap();
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from(held >> bits & 0xFF).unwrap());
        }
    }
    bytes
}

fn key(flags: u16, algorithm: u8) -> Vec<u8> {
    let mut record = flags.to_be_bytes().to_vec();
    record.extend([3, algorithm]);
    record.extend(decoded(KEY));
    record
}

fn named(number: u16, algorithm: u8) -> Vec<u8> {
    let mut record = number.to_be_bytes().to_vec();
    record.extend([algorithm, 2, 0xAB, 0xCD]);
    record
}

fn found(address: &str, parent: Answer<Vec<u8>>, own: Answer<Vec<u8>>) -> Dnssec {
    let mut answers = Some(vec![parent, own]);
    let found = look_up(&Url::parse(address).unwrap(), &mut |questions| {
        assert_eq!(questions[0].0, Kind::Ds);
        assert_eq!(questions[1].0, Kind::Dnskey);
        assert_eq!(questions[0].1, questions[1].1);
        answers.take().unwrap()
    });
    assert!(found.valid(), "{found:?}");
    let saved = serde_json::to_string(&found).unwrap();
    assert_eq!(serde_json::from_str::<Dnssec>(&saved).unwrap(), found);
    found
}

fn asked(parent: Vec<Vec<u8>>, own: Vec<Vec<u8>>) -> DnssecEnd {
    let (parent, own) = (Answer::Records(parent), Answer::Records(own));
    found("https://www.shop.dev/", parent, own).end
}

fn end(parent: Option<&[u16]>, own: Option<&[u16]>, algorithms: &[u8]) -> DnssecEnd {
    DnssecEnd::Asked {
        parent: parent.map(<[u16]>::to_vec),
        own: own.map(<[u16]>::to_vec),
        algorithms: algorithms.to_vec(),
    }
}

#[test]
fn the_number_of_a_key_is_the_one_of_the_standard() {
    assert_eq!(key_number(&key(256, 5)), 60485);
    // Every byte counts, also an odd one at the end.
    assert_eq!(key_number(&[0xFF, 0xFF, 0x00, 0x02, 0x01]), 0x0102);
}

#[test]
fn a_named_key_fits_by_its_number_and_its_algorithm() {
    let both = end(Some(&[60485]), Some(&[60485]), &[5]);
    assert_eq!(asked(vec![named(60485, 5)], vec![key(256, 5)]), both);
    let other = end(Some(&[60485]), Some(&[60485]), &[]);
    assert_eq!(asked(vec![named(60485, 8)], vec![key(256, 5)]), other);
    // One of the named keys is enough, while keys are changed.
    let changing = asked(vec![named(60485, 5), named(12, 5)], vec![key(256, 5)]);
    assert_eq!(changing, end(Some(&[12, 60485]), Some(&[60485]), &[5]));
}

#[test]
fn every_algorithm_of_a_confirmed_key_is_named_once() {
    let numbered = |algorithm| {
        let key = key(256, algorithm);
        (named(key_number(&key), algorithm), key)
    };
    let (parents, keys): (Vec<_>, Vec<_>) = [13, 8, 200].map(numbered).into_iter().unzip();
    let end = asked([parents.clone(), parents].concat(), keys);
    let DnssecEnd::Asked { algorithms, .. } = &end else {
        panic!("{end:?}");
    };
    assert_eq!(algorithms, &[8, 13, 200]);
    let saved = Dnssec {
        domain: "shop.dev".into(),
        end,
    };
    let rows = saved.display_rows(Language::En);
    let names = "RSA with SHA-256, ECDSA P-256 with SHA-256, number 200";
    assert_eq!(rows[3], ("dnssec.algorithms", names.to_owned()));
}

#[test]
fn records_that_name_no_key_of_the_domain_do_not_count() {
    // A key that signs no zone, another protocol, a cut record and a retired algorithm.
    let mut protocol = key(256, 5);
    protocol[2] = 1;
    let keys = vec![key(0, 5), protocol, vec![1, 0, 3, 5], key(256, 1)];
    let parents = vec![vec![1, 2, 3], named(60485, 1)];
    assert_eq!(asked(parents, keys), end(Some(&[]), Some(&[]), &[]));
}

#[test]
fn an_answer_that_did_not_come_stays_unknown() {
    let shop = "https://shop.dev/";
    let silent = found(shop, Answer::Unknown, Answer::Unknown);
    assert_eq!(silent.end, end(None, None, &[]));
    let partly = found(
        shop,
        Answer::Records(vec![named(60485, 5)]),
        Answer::Unknown,
    );
    assert_eq!(partly.end, end(Some(&[60485]), None, &[]));
    let unsigned = found(shop, Answer::Empty, Answer::Empty);
    assert_eq!(unsigned.end, end(Some(&[]), Some(&[]), &[]));
    let shared = found("https://shop.github.io/", Answer::Empty, Answer::Empty);
    let suffix = "github.io".to_owned();
    assert_eq!(shared.end, DnssecEnd::Shared { suffix });

    let address = Url::parse("https://192.0.2.7/").unwrap();
    let private = look_up(&address, &mut |_| panic!("asked"));
    assert_eq!(private.end, DnssecEnd::NotPublic {});
    assert!(private.valid());
}

#[test]
fn a_saved_check_that_contradicts_itself_is_refused() {
    let many: Vec<u16> = (0..11).collect();
    for end in [
        end(Some(&[7]), Some(&[]), &[8]),
        end(None, Some(&[7]), &[8]),
        end(Some(&[9, 7]), Some(&[]), &[]),
        end(Some(&many), Some(&[]), &[]),
        end(Some(&[7]), Some(&[7]), &[13, 8]),
        end(Some(&[7]), Some(&[7]), &[8, 8]),
        DnssecEnd::Shared {
            suffix: "github.io".into(),
        },
    ] {
        let saved = Dnssec {
            domain: "shop.dev".into(),
            end,
        };
        assert!(!saved.valid(), "{saved:?}");
    }
    let extra = r#"{"domain":"shop.dev","end":{"kind":"notPublic","more":1}}"#;
    assert!(serde_json::from_str::<Dnssec>(extra).is_err());
}
