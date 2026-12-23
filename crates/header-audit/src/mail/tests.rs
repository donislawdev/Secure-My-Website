use super::{
    Mail, MailEnd,
    dmarc::{DmarcEnd, DmarcRecord, Policy},
    look_up,
    spf::{Others, SpfEnd, SpfProblem, SpfRecord},
};
use crate::{dns::Answer, domain_name::domain_of};
use reqwest::Url;

/// The TXT records of a name. A name that is not listed has none, and one listed
/// without records does not answer.
type Zone<'a> = &'a [(&'a str, &'a [&'a str])];

fn answer(zone: Zone<'_>, name: &str) -> Answer<Vec<u8>> {
    match zone.iter().find(|(listed, _)| *listed == name) {
        None => Answer::Empty,
        Some((_, [])) => Answer::Unknown,
        Some((_, texts)) => {
            Answer::Records(texts.iter().map(|text| text.as_bytes().to_vec()).collect())
        }
    }
}

/// The mail records of the domain of `address`, and the names asked in each round.
fn found(address: &str, zone: Zone<'_>) -> (Mail, Vec<Vec<String>>) {
    let mut rounds = Vec::new();
    let mail = look_up(&Url::parse(address).unwrap(), &mut |names| {
        rounds.push(names.to_vec());
        names.iter().map(|name| answer(zone, name)).collect()
    });
    assert!(mail.valid(), "{mail:?}");
    let saved = serde_json::to_string(&mail).unwrap();
    assert_eq!(serde_json::from_str::<Mail>(&saved).unwrap(), mail);
    (mail, rounds)
}

fn spf(zone: Zone<'_>) -> SpfEnd {
    match found("https://shop.dev/", zone).0.end {
        MailEnd::Asked { spf, .. } => spf,
        other => panic!("{other:?}"),
    }
}

fn dmarc_at(address: &str, zone: Zone<'_>) -> DmarcEnd {
    match found(address, zone).0.end {
        MailEnd::Asked { dmarc, .. } => dmarc,
        other => panic!("{other:?}"),
    }
}

fn record(others: Others, lookups: u32) -> SpfRecord {
    SpfRecord {
        others: Some(others),
        lookups,
        depends_on_message: false,
        unanswered: false,
    }
}

fn is(record: SpfRecord) -> SpfEnd {
    SpfEnd::Found { record }
}

fn broken(problem: SpfProblem) -> SpfEnd {
    SpfEnd::Broken { problem }
}

#[test]
fn the_registered_domain_is_asked_once_for_every_host_of_it() {
    let zone: Zone = &[("shop.co.uk", &["v=spf1 -all"])];
    let (mail, rounds) = found("https://www.eu.shop.co.uk:8443/x", zone);
    assert_eq!(mail.domain, "shop.co.uk");
    let first = [
        "shop.co.uk",
        "_dmarc.shop.co.uk",
        "_dmarc.co.uk",
        "_dmarc.uk",
    ];
    assert_eq!(rounds, [first.map(str::to_owned).to_vec()]);
    let name = |address: &str| domain_of(&Url::parse(address).unwrap());
    assert_eq!(
        name("https://www.eu.shop.co.uk/"),
        name("http://shop.co.uk/")
    );
    assert_eq!(name("https://127.0.0.1/"), "127.0.0.1");
}

#[test]
fn a_private_name_is_not_asked_and_a_shared_one_is_judged_only_by_its_own_records() {
    let (mail, rounds) = found("https://shop.test/", &[]);
    assert_eq!((mail.end, rounds.len()), (MailEnd::NotPublic {}, 0));

    let shared = MailEnd::Shared {
        suffix: "github.io".into(),
    };
    let above: Zone = &[("_dmarc.github.io", &["v=DMARC1; p=reject"])];
    for zone in [&[], above] {
        assert_eq!(found("https://octo.github.io/", zone).0.end, shared);
    }
    let own: Zone = &[("octo.github.io", &["v=spf1 -all"])];
    let (mail, _) = found("https://octo.github.io/", own);
    assert!(matches!(mail.end, MailEnd::Asked { .. }), "{mail:?}");
}

#[test]
fn what_follows_the_last_named_server_decides_about_the_others() {
    for (text, expected) in [
        ("v=spf1 -all", record(Others::Refused, 0)),
        (
            "v=spf1 ip4:192.0.2.0/24 ~all",
            record(Others::Suspicious, 0),
        ),
        ("V=SPF1  a  mx/24//64 ?ALL ", record(Others::NoOpinion, 2)),
        ("v=spf1", record(Others::NoOpinion, 0)),
        ("v=spf1 a:mail.shop.dev", record(Others::NoOpinion, 1)),
        ("v=spf1 +all", record(Others::Allowed, 0)),
        ("v=spf1 all", record(Others::Allowed, 0)),
        ("v=spf1 ip4:0.0.0.0/0 -all", record(Others::Allowed, 0)),
        ("v=spf1 -ip6:::/0 -all", record(Others::Refused, 0)),
        // Nothing after `all` is ever used, and a redirect next to it neither.
        ("v=spf1 -all a mx", record(Others::Refused, 0)),
        (
            "v=spf1 redirect=_spf.shop.dev -all",
            record(Others::Refused, 0),
        ),
        (
            "v=spf1 exp=why.shop.dev x-y=1 -all",
            record(Others::Refused, 0),
        ),
    ] {
        assert_eq!(
            spf(&[("shop.dev", &["other", text])]),
            is(expected),
            "{text}"
        );
    }
}

#[test]
fn records_that_are_not_spf_do_not_count_and_two_that_are_break_it() {
    let missing = SpfEnd::Missing {};
    assert_eq!(spf(&[]), missing);
    assert_eq!(
        spf(&[("shop.dev", &["v=spf10 -all", "spf1 -all"])]),
        missing
    );
    assert_eq!(spf(&[("shop.dev", &[])]), SpfEnd::NoAnswer {});
    let several = SpfProblem::Several {
        domain: "shop.dev".into(),
        count: 2,
    };
    let two: &[&str] = &["v=spf1 -all", "v=spf1 mx -all"];
    assert_eq!(spf(&[("shop.dev", two)]), broken(several));
}

#[test]
fn one_part_that_breaks_the_rules_breaks_the_record() {
    for (text, term) in [
        ("v=spf1; -all", "v=spf1;"),
        ("v=spf1 ipv4:192.0.2.1 -all", "ipv4:192.0.2.1"),
        ("v=spf1 ip4:192.0.2.300 -all", "ip4:192.0.2.300"),
        ("v=spf1 ip4:192.0.2.1/33 -all", "ip4:192.0.2.1/33"),
        ("v=spf1 ip4:mail.shop.dev -all", "ip4:mail.shop.dev"),
        ("v=spf1 ip6:192.0.2.1 -all", "ip6:192.0.2.1"),
        ("v=spf1 include -all", "include"),
        ("v=spf1 include: -all", "include:"),
        ("v=spf1 include:mail -all", "include:mail"),
        ("v=spf1 include:192.0.2.1 -all", "include:192.0.2.1"),
        ("v=spf1 a/33 -all", "a/33"),
        ("v=spf1 a:shop.dev/ -all", "a:shop.dev/"),
        ("v=spf1 exists:%x.shop.dev -all", "exists:%x.shop.dev"),
        ("v=spf1 all: a", "all:"),
        ("v=spf1 -all,", "-all,"),
        // Also after `all`, because the whole record is read before it is used.
        ("v=spf1 -all wrong", "wrong"),
        ("v=spf1 redirect=a.dev redirect=b.dev", "redirect=b.dev"),
        ("v=spf1 exp=a.dev exp=b.dev -all", "exp=b.dev"),
        ("v=spf1 p\u{142}atki -all", "p?atki"),
    ] {
        let problem = SpfProblem::Term {
            domain: "shop.dev".into(),
            term: term.into(),
        };
        assert_eq!(spf(&[("shop.dev", &[text])]), broken(problem), "{text}");
    }
    let long = format!("v=spf1 {} -all", "x".repeat(500));
    match spf(&[("shop.dev", &[&long])]) {
        SpfEnd::Broken {
            problem: SpfProblem::Term { term, .. },
        } => assert!(term.len() == 120 && term.ends_with("..."), "{term}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn included_records_are_read_at_every_depth() {
    let zone: Zone = &[
        ("shop.dev", &["v=spf1 include:A.test. include:b.test -all"]),
        ("a.test", &["v=spf1 include:c.test mx ~all"]),
        ("b.test", &["v=spf1 ip4:192.0.2.1 ?all"]),
        ("c.test", &["v=spf1 a -all"]),
    ];
    assert_eq!(spf(zone), is(record(Others::Refused, 5)));
    let rounds = found("https://shop.dev/", zone).1;
    assert_eq!(rounds[1..], [vec!["a.test", "b.test"], vec!["c.test"]]);

    // A redirect takes the answer about other servers from the record it names.
    let redirect: Zone = &[
        ("shop.dev", &["v=spf1 redirect=_spf.shop.dev"]),
        ("_spf.shop.dev", &["v=spf1 include:a.test ~all"]),
        ("a.test", &["v=spf1 -all"]),
    ];
    assert_eq!(spf(redirect), is(record(Others::Suspicious, 2)));
}

#[test]
fn an_included_record_that_allows_everyone_allows_everyone() {
    let including = |qualifier: &str| {
        let own = format!("v=spf1 {qualifier}include:a.test -all");
        spf(&[("shop.dev", &[&own]), ("a.test", &["v=spf1 +all"])])
    };
    assert_eq!(including(""), is(record(Others::Allowed, 1)));
    // Refusing whoever the record allows is odd, but does not open the domain.
    assert_eq!(including("-"), is(record(Others::Refused, 1)));
}

#[test]
fn a_broken_included_record_breaks_the_one_that_includes_it() {
    let own = ("shop.dev", &["v=spf1 include:a.test -all"] as &[&str]);
    let domain = || "a.test".to_owned();
    for (texts, problem) in [
        (None, SpfProblem::Included { domain: domain() }),
        (
            Some(&["not spf"] as &[&str]),
            SpfProblem::Included { domain: domain() },
        ),
        (
            Some(&["v=spf1 a", "v=spf1 mx"]),
            SpfProblem::Several {
                domain: domain(),
                count: 2,
            },
        ),
        (
            Some(&["v=spf1 wrong"]),
            SpfProblem::Term {
                domain: domain(),
                term: "wrong".into(),
            },
        ),
    ] {
        let mut zone = vec![own];
        zone.extend(texts.map(|texts| ("a.test", texts)));
        assert_eq!(spf(&zone), broken(problem));
    }
}

#[test]
fn more_than_ten_lookups_break_the_record_and_end_the_questions() {
    let terms = |count: usize| format!("v=spf1{} -all", " a:mail.shop.dev".repeat(count));
    let ten = terms(10);
    assert_eq!(
        spf(&[("shop.dev", &[&ten])]),
        is(record(Others::Refused, 10))
    );
    let eleven = terms(11);
    let lookups = || broken(SpfProblem::Lookups {});
    assert_eq!(spf(&[("shop.dev", &[&eleven])]), lookups());

    // Records that include each other would go on forever.
    let circle: Zone = &[
        ("shop.dev", &["v=spf1 include:a.test -all"]),
        ("a.test", &["v=spf1 include:shop.dev -all"]),
    ];
    let (mail, rounds) = found("https://shop.dev/", circle);
    let MailEnd::Asked { spf, .. } = mail.end else {
        panic!("{mail:?}")
    };
    assert_eq!(spf, lookups());
    assert_eq!(rounds.len(), 11);
}

#[test]
fn what_cannot_be_settled_is_said() {
    let part = |own: &str| {
        spf(&[
            ("shop.dev", &[own]),
            ("silent.test", &[]),
            ("a.test", &["v=spf1 include:deep.test -all"]),
        ])
    };
    let unanswered = |others| SpfRecord {
        unanswered: true,
        ..record(others, 1)
    };
    assert_eq!(
        part("v=spf1 include:silent.test -all"),
        is(unanswered(Others::Refused))
    );
    // The record that says what happens to other servers did not answer.
    let nothing = SpfRecord {
        others: None,
        ..unanswered(Others::Refused)
    };
    assert_eq!(part("v=spf1 redirect=silent.test"), is(nothing));
    // Once a record is missing, those one level deeper are not asked for.
    let two = SpfRecord {
        lookups: 3,
        ..unanswered(Others::Refused)
    };
    assert_eq!(
        part("v=spf1 include:silent.test include:a.test -all"),
        is(two)
    );
    // The name depends on the sender of each message.
    let own = "v=spf1 include:%{ir}.%{v}._spf.%{d2}.shop.dev exists:%{i}.a.test -all";
    let depends = SpfRecord {
        depends_on_message: true,
        ..record(Others::Refused, 2)
    };
    assert_eq!(part(own), is(depends));
}

fn policy(domain: &str, policy: Option<Policy>, subdomains: Option<Policy>) -> DmarcRecord {
    DmarcRecord {
        domain: domain.into(),
        policy,
        subdomains,
        testing: false,
        reports: false,
    }
}

#[test]
fn a_dmarc_record_says_what_happens_to_mail_of_the_domain_and_its_subdomains() {
    let (none, quarantine, reject) = (
        Some(Policy::None),
        Some(Policy::Quarantine),
        Some(Policy::Reject),
    );
    let own = |main, subdomains| policy("shop.dev", main, subdomains);
    for (text, expected) in [
        ("v=DMARC1; p=reject", own(reject, reject)),
        ("V = DMARC1 ;P=Reject;;", own(reject, reject)),
        ("v=DMARC1;p=reject;sp=none", own(reject, none)),
        ("v=DMARC1;p=reject;np=none", own(reject, none)),
        (
            "v=DMARC1;p=none;sp=reject;np=quarantine",
            own(none, quarantine),
        ),
        (
            "v=DMARC1;p=quarantine;pct=10;fo=1",
            own(quarantine, quarantine),
        ),
        // Receivers cannot use any of it when one policy cannot be read.
        ("v=DMARC1", own(None, None)),
        ("v=DMARC1; p=block", own(None, None)),
        ("v=DMARC1; p=reject; sp=", own(None, None)),
        ("v=DMARC1; sp=reject", own(None, None)),
        (
            "v=DMARC1; p=reject; t=y; rua=mailto:a@shop.dev",
            DmarcRecord {
                testing: true,
                reports: true,
                ..own(reject, reject)
            },
        ),
    ] {
        let zone: Zone = &[("_dmarc.shop.dev", &["other", text])];
        let end = dmarc_at("https://www.shop.dev/", zone);
        assert_eq!(end, DmarcEnd::Found { record: expected }, "{text}");
        let saved = serde_json::to_string(&end).unwrap();
        assert!(!saved.contains('@'), "{saved}");
    }
}

#[test]
fn a_dmarc_record_receivers_skip_is_told_from_a_missing_one() {
    let at = |texts: &[&str]| dmarc_at("https://shop.dev/", &[("_dmarc.shop.dev", texts)]);
    let good = "v=DMARC1; p=reject";
    assert_eq!(at(&[good, good]), DmarcEnd::Several { count: 2 });
    for text in ["v=dmarc1; p=reject", "p=reject; v=DMARC1", "\"v=DMARC1\""] {
        assert_eq!(at(&[text]), DmarcEnd::Unreadable {}, "{text}");
    }
    assert_eq!(at(&["v=spf1 -all"]), DmarcEnd::Missing {});
    assert_eq!(at(&[]), DmarcEnd::NoAnswer {});
}

#[test]
fn without_a_record_of_its_own_the_domain_gets_the_one_of_its_suffix() {
    let end = |zone: Zone| dmarc_at("https://shop.co.uk/", zone);
    let suffix = "v=DMARC1; p=reject; sp=quarantine; psd=y";
    let record = policy("co.uk", Some(Policy::Quarantine), Some(Policy::Quarantine));
    assert_eq!(
        end(&[("_dmarc.co.uk", &[suffix])]),
        DmarcEnd::Found { record }
    );
    // Two records above are no answer for this domain.
    assert_eq!(
        end(&[("_dmarc.co.uk", &[suffix, suffix])]),
        DmarcEnd::Missing {}
    );
}

#[test]
fn a_saved_answer_that_contradicts_itself_is_refused() {
    let asked = |spf, dmarc| Mail {
        domain: "shop.dev".into(),
        end: MailEnd::Asked { spf, dmarc },
    };
    let spf = |spf| asked(spf, DmarcEnd::Missing {});
    let dmarc = |dmarc| asked(SpfEnd::Missing {}, dmarc);
    let term = |term: &str| SpfProblem::Term {
        domain: "shop.dev".into(),
        term: term.into(),
    };
    for mail in [
        spf(is(record(Others::Refused, 11))),
        spf(broken(term(""))),
        spf(broken(term("two words"))),
        spf(broken(term(&"x".repeat(121)))),
        spf(broken(SpfProblem::Several {
            domain: "shop.dev".into(),
            count: 1,
        })),
        dmarc(DmarcEnd::Several { count: 1 }),
        dmarc(DmarcEnd::Found {
            record: policy("other.dev", Some(Policy::None), Some(Policy::None)),
        }),
        dmarc(DmarcEnd::Found {
            record: policy("shop.dev", Some(Policy::None), None),
        }),
        Mail {
            domain: "shop.dev".into(),
            end: MailEnd::Shared {
                suffix: "github.io".into(),
            },
        },
        Mail {
            domain: String::new(),
            end: MailEnd::NotPublic {},
        },
    ] {
        assert!(!mail.valid(), "{mail:?}");
    }
    for end in [
        r#"{"kind":"notPublic","more":1}"#,
        r#"{"kind":"asked","spf":{"kind":"missing","more":1},"dmarc":{"kind":"missing"}}"#,
        r#"{"kind":"asked","spf":{"kind":"missing"},"dmarc":{"kind":"noAnswer","more":1}}"#,
    ] {
        let saved = format!(r#"{{"domain":"shop.dev","end":{end}}}"#);
        assert!(serde_json::from_str::<Mail>(&saved).is_err(), "{saved}");
    }
}
