use super::*;
use reqwest::header::{HeaderName, HeaderValue};

const NOW: i64 = 1_700_000_000;

type Fields = Vec<(&'static str, &'static str)>;
/// A name, the status code and response fields, then the expected browser
/// and shared reuse, the result and its explanation.
type Case = (
    &'static str,
    u16,
    Fields,
    Reuse,
    Reuse,
    Status,
    &'static str,
);

fn headers(fields: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
    map
}

fn run(token: bool, status: u16, fields: &[(&str, &str)]) -> (Finding, CachePolicy) {
    run_with(token, false, status, fields)
}

/// `cookie` says whether the final response sets a cookie the browser keeps.
fn run_with(
    token: bool,
    cookie: bool,
    status: u16,
    fields: &[(&str, &str)],
) -> (Finding, CachePolicy) {
    let mut settings = ObservedSettings::default();
    let authentication = if token {
        RequestAuthentication::Bearer
    } else {
        RequestAuthentication::None
    };
    let finding = evaluate_at(
        authentication,
        status,
        &headers(fields),
        cookie,
        &mut settings,
        NOW,
    );
    let policy = settings.cache.expect("the policy is always recorded");
    assert!(policy.valid(), "{fields:?} produced an invalid policy");
    assert_eq!(policy.shared_cookie.is_some(), cookie, "{fields:?}");
    (finding, policy)
}

fn seconds(value: &str) -> Reuse {
    Reuse::Reuses(value.to_owned())
}

const CC: &str = "cache-control";

fn judge_token_responses(cases: Vec<Case>) {
    for (name, status, fields, browser, shared, result, detail) in cases {
        let (finding, policy) = run(true, status, &fields);
        assert_eq!(policy.browser, browser, "{name}: browser");
        assert_eq!(policy.shared, shared, "{name}: shared");
        assert_eq!(
            (finding.status, finding.detail_key),
            (result, detail),
            "{name}"
        );
        assert_eq!(finding.id, "cache");
    }
}

#[test]
fn token_responses_follow_rfc_9111_storage() {
    use Reuse::*;
    judge_token_responses(vec![
        (
            "nothing declared",
            200,
            vec![],
            Heuristic,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "no-store",
            200,
            vec![(CC, "no-store")],
            NotStored,
            NotStored,
            Status::Pass,
            "detail.cacheNoStore",
        ),
        (
            "error without lifetime",
            500,
            vec![],
            NotStored,
            NotStored,
            Status::Pass,
            "detail.cacheNotStorable",
        ),
        (
            "public with lifetime",
            200,
            vec![(CC, "public, max-age=3600")],
            seconds("3600"),
            seconds("3600"),
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "must-revalidate alone",
            200,
            vec![(CC, "must-revalidate")],
            Heuristic,
            Heuristic,
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "s-maxage",
            200,
            vec![(CC, "s-maxage=60")],
            Heuristic,
            seconds("60"),
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "s-maxage on an error",
            500,
            vec![(CC, "s-maxage=60")],
            NotStored,
            seconds("60"),
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "private",
            200,
            vec![(CC, "private, max-age=600")],
            seconds("600"),
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "private wins over public",
            200,
            vec![(CC, "public, private, max-age=600")],
            seconds("600"),
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "copy per token",
            200,
            vec![
                (CC, "public, max-age=60"),
                ("vary", "Accept, Authorization"),
            ],
            seconds("60"),
            PerToken,
            Status::Review,
            "detail.cacheSharedCopy",
        ),
    ]);
}

#[test]
fn token_responses_follow_rfc_9111_reuse() {
    use Reuse::*;
    judge_token_responses(vec![
        (
            "no-cache",
            200,
            vec![(CC, "public, no-cache")],
            AfterCheck,
            AfterCheck,
            Status::Review,
            "detail.cacheSharedCopy",
        ),
        (
            "expired with must-revalidate",
            200,
            vec![(CC, "max-age=0, must-revalidate")],
            AfterCheck,
            AfterCheck,
            Status::Review,
            "detail.cacheSharedCopy",
        ),
        (
            "vary star",
            200,
            vec![(CC, "public, max-age=60"), ("vary", "*")],
            AfterCheck,
            AfterCheck,
            Status::Review,
            "detail.cacheSharedCopy",
        ),
        (
            "must-understand cancels no-store",
            200,
            vec![(CC, "no-store, must-understand")],
            Heuristic,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "qualified private limits fields only",
            200,
            vec![(CC, "private=\"set-cookie\", public, max-age=60")],
            seconds("60"),
            seconds("60"),
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "qualified no-cache limits fields only",
            200,
            vec![(CC, "no-cache=\"set-cookie\", private")],
            Heuristic,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "stale-while-revalidate extends reuse",
            200,
            vec![(CC, "public, max-age=0, stale-while-revalidate=30")],
            seconds("30"),
            seconds("30"),
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "s-maxage forbids stale for shared",
            200,
            vec![(CC, "public, s-maxage=0, stale-while-revalidate=30")],
            Heuristic,
            AfterCheck,
            Status::Review,
            "detail.cacheSharedCopy",
        ),
        (
            "proxy-revalidate forbids stale for shared",
            200,
            vec![(
                CC,
                "public, proxy-revalidate, max-age=0, stale-while-revalidate=30",
            )],
            seconds("30"),
            AfterCheck,
            Status::Review,
            "detail.cacheSharedCopy",
        ),
    ]);
}

#[test]
fn token_responses_follow_the_declared_lifetime() {
    use Reuse::*;
    judge_token_responses(vec![
        (
            "first of repeated values",
            200,
            vec![(CC, "max-age=60, max-age=0")],
            seconds("60"),
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "quoted seconds",
            200,
            vec![(CC, "max-age=\"60\"")],
            seconds("60"),
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "unreadable seconds",
            200,
            vec![(CC, "max-age=1.5")],
            AfterCheck,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "missing seconds",
            200,
            vec![(CC, "max-age")],
            AfterCheck,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "overflow",
            200,
            vec![(CC, "max-age=99999999999999999999999")],
            seconds("18446744073709551615"),
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "expires zero",
            200,
            vec![("expires", "0")],
            AfterCheck,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "expires makes an error storable",
            500,
            vec![("expires", "Thu, 01 Jan 2099 00:00:00 GMT")],
            seconds("2370908800"),
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "expires against date",
            200,
            vec![
                (CC, "public"),
                ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
                ("expires", "Sun, 06 Nov 1994 09:49:37 GMT"),
            ],
            seconds("3600"),
            seconds("3600"),
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "expires before date",
            200,
            vec![
                (CC, "public"),
                ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
                ("expires", "Sun, 06 Nov 1994 07:49:37 GMT"),
            ],
            AfterCheck,
            AfterCheck,
            Status::Review,
            "detail.cacheSharedCopy",
        ),
        (
            "max-age wins over expires",
            200,
            vec![(CC, "public, max-age=10"), ("expires", "0")],
            seconds("10"),
            seconds("10"),
            Status::Warning,
            "detail.cacheShared",
        ),
    ]);
}

#[test]
fn token_responses_follow_combined_and_malformed_fields() {
    use Reuse::*;
    judge_token_responses(vec![
        (
            "fields combine",
            200,
            vec![(CC, "public"), (CC, "max-age=60")],
            seconds("60"),
            seconds("60"),
            Status::Warning,
            "detail.cacheShared",
        ),
        (
            "case of names",
            200,
            vec![(CC, "No-Store")],
            NotStored,
            NotStored,
            Status::Pass,
            "detail.cacheNoStore",
        ),
        (
            "value on no-store",
            200,
            vec![(CC, "no-store=1")],
            Heuristic,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
        (
            "unterminated quote",
            200,
            vec![(CC, "private=\"a, no-store")],
            Heuristic,
            NotStored,
            Status::Review,
            "detail.cacheBrowser",
        ),
    ]);
}

#[test]
fn notes_explain_what_changed_the_reading() {
    use Note::*;
    let cases: Vec<(Fields, Vec<Note>)> = vec![
        (
            vec![(CC, "no-store, must-understand")],
            vec![MustUnderstand],
        ),
        (vec![(CC, "private=\"set-cookie\"")], vec![QualifiedPrivate]),
        (
            vec![(CC, "no-cache=\"set-cookie\"")],
            vec![QualifiedNoCache],
        ),
        (vec![(CC, "max-age=60, max-age=0")], vec![Repeated]),
        (vec![(CC, "max-age=60, max-age=60")], vec![]),
        (vec![(CC, "max-age=60, max-age=x")], vec![Repeated]),
        (vec![(CC, "max-age=x")], vec![InvalidLifetime]),
        (
            vec![("expires", "0"), ("expires", "1")],
            vec![Repeated, InvalidLifetime],
        ),
        // Expires does not count once max-age is there.
        (
            vec![(CC, "max-age=5"), ("expires", "0"), ("expires", "1")],
            vec![],
        ),
        (vec![(CC, "no-store=1")], vec![Unreadable]),
        (vec![(CC, "max age=5")], vec![Unreadable]),
        (vec![(CC, "private=\"a")], vec![Unreadable]),
        (vec![(CC, "private=\"a\"b\"")], vec![Unreadable]),
        (vec![(CC, "max-age=5, \u{fc}")], vec![Unreadable]),
        (vec![("vary", "\u{fc}")], vec![Unreadable]),
        (
            vec![(CC, "max-age=0, stale-while-revalidate=9")],
            vec![StaleWhileRevalidate],
        ),
        (
            vec![(CC, "max-age=0, must-revalidate, stale-while-revalidate=9")],
            vec![],
        ),
        (
            vec![(CC, "max-age=9, stale-if-error=9")],
            vec![StaleIfError],
        ),
        (vec![(CC, "no-cache, stale-if-error=9")], vec![]),
        (vec![("vary", "*")], vec![VaryAll]),
        (vec![(CC, "no-store"), ("vary", "*")], vec![]),
        (vec![("pragma", "no-cache")], vec![Pragma]),
        (vec![(CC, "no-store"), ("pragma", "no-cache")], vec![]),
        (
            vec![
                (CC, "max-age=x, no-store, must-understand"),
                ("pragma", "NO-CACHE"),
            ],
            vec![MustUnderstand, InvalidLifetime, Pragma],
        ),
    ];
    for (fields, notes) in cases {
        let (_, policy) = run(true, 200, &fields);
        assert_eq!(policy.notes, notes, "{fields:?}");
    }
}

#[test]
fn directives_are_listed_once_in_order_without_values() {
    let (_, policy) = run(
        true,
        200,
        &[
            (
                "cache-control",
                "PUBLIC, max-age=1, community=\"UCI\", public",
            ),
            ("cache-control", "x-ext, , immutable, s-maxage=2"),
        ],
    );
    assert_eq!(
        policy.directives,
        [
            Directive::Public,
            Directive::MaxAge,
            Directive::Immutable,
            Directive::SMaxage
        ]
    );
    assert_eq!(policy.other_directives, 2);
    assert_eq!(
        serde_json::to_value(&policy).unwrap(),
        serde_json::json!({
            "directives": ["public", "max-age", "immutable", "s-maxage"],
            "otherDirectives": 2,
            "browser": { "reuses": "1" },
            "shared": { "reuses": "2" },
            "notes": [],
        })
    );
    assert_eq!(
        serde_json::to_value(Directive::ALL).unwrap(),
        serde_json::json!(Directive::ALL.map(Directive::name))
    );
}

/// A name, the status code and response fields, then the expected shared reuse and
/// what shared caches may do with the cookie.
type CookieCase = (&'static str, u16, Fields, Reuse, Reuse);

/// Judges responses that set a cookie and came without a token.
fn judge_cookie_responses(expected: (Status, &'static str), cases: Vec<CookieCase>) {
    for (name, status, fields, shared, cookie) in cases {
        let (finding, policy) = run_with(false, true, status, &fields);
        assert_eq!(policy.shared, shared, "{name}: shared");
        assert_eq!(policy.shared_cookie, Some(cookie), "{name}: cookie");
        assert_eq!((finding.status, finding.detail_key), expected, "{name}");
        // The same response without the cookie is not judged.
        let (finding, _) = run(false, status, &fields);
        assert_eq!(
            (finding.status, finding.detail_key),
            (Status::NotApplicable, "detail.cacheNoMarker"),
            "{name}"
        );
    }
}

#[test]
fn shared_caches_may_hand_a_cookie_to_other_visitors() {
    use Reuse::*;
    let expected = (Status::Review, "detail.cacheCookieShared");
    judge_cookie_responses(
        expected,
        vec![
            ("nothing declared", 200, vec![], Heuristic, Heuristic),
            (
                "public with lifetime",
                200,
                vec![(CC, "public, max-age=3600")],
                seconds("3600"),
                seconds("3600"),
            ),
            ("redirect", 301, vec![], Heuristic, Heuristic),
            (
                // The next visitor without a cookie matches the stored response.
                "vary cookie",
                200,
                vec![(CC, "max-age=60"), ("vary", "Cookie")],
                seconds("60"),
                seconds("60"),
            ),
            (
                "private names another field",
                200,
                vec![(CC, "private=\"x-session\", max-age=60")],
                seconds("60"),
                seconds("60"),
            ),
            (
                // Escapes are not decoded, so the name is not recognized.
                "escaped name",
                200,
                vec![(CC, "private=\"set\\-cookie\", max-age=60")],
                seconds("60"),
                seconds("60"),
            ),
        ],
    );
}

#[test]
fn shared_caches_keep_a_cookie_but_ask_the_server_first() {
    use Reuse::*;
    let expected = (Status::Review, "detail.cacheCookieCopy");
    judge_cookie_responses(
        expected,
        vec![
            (
                "no-cache",
                200,
                vec![(CC, "no-cache")],
                AfterCheck,
                AfterCheck,
            ),
            (
                "expired",
                200,
                vec![(CC, "max-age=0")],
                AfterCheck,
                AfterCheck,
            ),
            (
                "vary star",
                200,
                vec![(CC, "max-age=60"), ("vary", "*")],
                AfterCheck,
                AfterCheck,
            ),
            (
                "no-cache names the cookie",
                200,
                vec![(CC, "no-cache=\"set-cookie\", max-age=60")],
                seconds("60"),
                AfterCheck,
            ),
            (
                "no-cache names the cookie without a lifetime",
                200,
                vec![(CC, "no-cache=\"Set-Cookie\"")],
                Heuristic,
                AfterCheck,
            ),
        ],
    );
}

#[test]
fn shared_caches_do_not_keep_the_cookie() {
    use Reuse::*;
    let expected = (Status::Pass, "detail.cacheCookieNotShared");
    judge_cookie_responses(
        expected,
        vec![
            (
                "no-cache names the cookie on an error",
                500,
                vec![(CC, "no-cache=\"set-cookie\"")],
                NotStored,
                NotStored,
            ),
            (
                "private names the cookie",
                200,
                vec![(CC, "private=\"set-cookie\", public, max-age=60")],
                seconds("60"),
                NotStored,
            ),
            (
                "private lists the cookie among other fields",
                200,
                vec![(CC, "private=\" X-A ,\tSET-COOKIE \", max-age=60")],
                seconds("60"),
                NotStored,
            ),
            (
                "private names the cookie in token form",
                200,
                vec![(CC, "max-age=60, private=Set-Cookie")],
                seconds("60"),
                NotStored,
            ),
            ("private", 200, vec![(CC, "private")], NotStored, NotStored),
            (
                "no-store",
                200,
                vec![(CC, "no-store")],
                NotStored,
                NotStored,
            ),
            ("error without lifetime", 500, vec![], NotStored, NotStored),
        ],
    );
}

#[test]
fn a_token_outranks_the_cookie_and_a_304_is_not_judged() {
    let public = ("cache-control", "public, max-age=60");
    // The token decides the result, the cookie reach is still recorded.
    let (finding, policy) = run_with(true, true, 200, &[public]);
    assert_eq!(
        (finding.status, finding.detail_key),
        (Status::Warning, "detail.cacheShared")
    );
    assert_eq!(policy.shared_cookie, Some(seconds("60")));
    let (finding, policy) = run_with(true, true, 200, &[public, ("vary", "Authorization")]);
    assert_eq!(finding.detail_key, "detail.cacheSharedCopy");
    assert_eq!(policy.shared_cookie, Some(Reuse::PerToken));
    for status in [401, 403] {
        let (finding, _) = run_with(true, true, status, &[public]);
        assert_eq!(finding.detail_key, "detail.cacheRefused", "{status}");
    }
    // A 304 updates a stored response, whose policy the audit cannot see.
    for (token, cookie) in [(true, false), (false, true), (true, true)] {
        let (finding, _) = run_with(token, cookie, 304, &[public]);
        assert_eq!(
            (finding.status, finding.detail_key),
            (Status::Review, "detail.notModified"),
            "{token} {cookie}"
        );
    }
    let (finding, _) = run(false, 304, &[public]);
    assert_eq!(finding.detail_key, "detail.cacheNoMarker");
}

#[test]
fn without_a_token_or_with_a_refused_token_nothing_is_judged() {
    let shared = [
        ("cache-control", "public, max-age=60"),
        ("vary", "Authorization"),
    ];
    let (finding, policy) = run(false, 200, &shared);
    assert_eq!(
        (finding.status, finding.detail_key),
        (Status::NotApplicable, "detail.cacheNoMarker")
    );
    // Anonymous visitors share the absent Authorization value.
    assert_eq!(policy.shared, seconds("60"));
    let (_, policy) = run(false, 200, &[]);
    assert_eq!(
        (policy.browser, policy.shared),
        (Reuse::Heuristic, Reuse::Heuristic)
    );
    for status in [401, 403] {
        let (finding, _) = run(true, status, &shared);
        assert_eq!(
            (finding.status, finding.detail_key),
            (Status::NotApplicable, "detail.cacheRefused"),
            "{status}"
        );
    }
}

#[test]
fn the_validator_rejects_what_an_audit_never_writes() {
    let (_, good) = run(true, 200, &[("cache-control", "public, max-age=1")]);
    let broken = [
        CachePolicy {
            directives: vec![Directive::Public, Directive::Public],
            ..good.clone()
        },
        CachePolicy {
            browser: Reuse::PerToken,
            ..good.clone()
        },
        CachePolicy {
            shared: seconds("0"),
            ..good.clone()
        },
        CachePolicy {
            shared: seconds("01"),
            ..good.clone()
        },
        CachePolicy {
            browser: seconds("18446744073709551616"),
            ..good.clone()
        },
        CachePolicy {
            notes: vec![Note::Pragma, Note::Repeated],
            ..good.clone()
        },
        CachePolicy {
            notes: vec![Note::Pragma, Note::Pragma],
            ..good.clone()
        },
        // The cookie reach is the shared reach, or limited by private or
        // no-cache naming Set-Cookie, never longer or different.
        CachePolicy {
            shared_cookie: Some(seconds("2")),
            ..good.clone()
        },
        CachePolicy {
            shared_cookie: Some(Reuse::Heuristic),
            ..good.clone()
        },
        CachePolicy {
            shared_cookie: Some(seconds("0")),
            ..good.clone()
        },
        CachePolicy {
            shared: Reuse::NotStored,
            shared_cookie: Some(Reuse::AfterCheck),
            ..good.clone()
        },
        CachePolicy {
            shared_cookie: Some(Reuse::PerToken),
            ..good.clone()
        },
    ];
    assert!(good.valid());
    for cookie in [Reuse::NotStored, Reuse::AfterCheck, seconds("1")] {
        let policy = CachePolicy {
            shared_cookie: Some(cookie),
            ..good.clone()
        };
        assert!(policy.valid(), "{policy:?}");
    }
    for policy in broken {
        assert!(!policy.valid(), "{policy:?}");
    }
}

#[test]
fn rows_name_both_caches_the_directives_and_the_notes() {
    let (_, policy) = run(
        true,
        200,
        &[
            (
                "cache-control",
                "public, max-age=0, stale-while-revalidate=30, x-a, x-b",
            ),
            ("vary", "authorization"),
        ],
    );
    let rows = policy.rows(Language::En);
    let labels: Vec<_> = rows.iter().map(|(label, _)| *label).collect();
    assert_eq!(
        labels,
        [
            "cache.browser",
            "cache.shared",
            "cache.directives",
            "cache.note"
        ]
    );
    assert!(rows[0].1.contains("30"), "{}", rows[0].1);
    assert_eq!(rows[1].1, Language::En.text("cache.reuse.perToken"));
    assert!(
        rows[2]
            .1
            .starts_with("public, max-age, stale-while-revalidate, ")
    );
    assert!(rows[2].1.contains('2'), "{}", rows[2].1);
    let (_, empty) = run(true, 200, &[]);
    assert_eq!(
        empty.rows(Language::En)[2].1,
        Language::En.text("cache.directivesNone")
    );
    // The cookie row follows the shared caches when the response sets one.
    let (_, cookie) = run_with(
        false,
        true,
        200,
        &[("cache-control", "max-age=60, no-cache=\"set-cookie\"")],
    );
    for language in [Language::En, Language::Pl] {
        let rows = cookie.rows(language);
        assert_eq!(rows[2].0, "cache.sharedCookie");
        assert_eq!(rows[2].1, language.text("cache.reuse.afterCheck"));
        assert_eq!(rows[3].0, "cache.directives");
    }
    assert_eq!(
        serde_json::to_value(&cookie).unwrap()["sharedCookie"],
        "afterCheck"
    );
}
