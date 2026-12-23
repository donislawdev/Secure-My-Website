use super::*;
use reqwest::header::HeaderValue;

/// Fri, 15 Jan 2027 08:00:00 GMT.
const NOW: i64 = 1_800_000_000;

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn one(target: &str, field: &str) -> CookieRecord {
    record(&url(target), field.as_bytes(), NOW)
}

fn collect(target: &str, fields: &[&str]) -> (Finding, ObservedSettings) {
    let mut headers = HeaderMap::new();
    for field in fields {
        headers.append("set-cookie", HeaderValue::from_str(field).unwrap());
    }
    let mut collector = Collector::default();
    collector.observe_at(&url(target), &headers, NOW);
    let mut settings = ObservedSettings::default();
    let finding = collector.finish(&mut settings);
    if let Some(cookies) = &settings.cookies {
        assert!(cookies.valid(), "an audit must produce a valid inventory");
    }
    (finding, settings)
}

fn rejection(record: &CookieRecord) -> Option<CookieNote> {
    (record.effect == Effect::Rejected).then(|| record.notes[0])
}

#[test]
fn a_host_prefixed_cookie_with_every_protection_passes() {
    let record = one(
        "https://example.test/",
        "__Host-sid=private-canary; Secure; HttpOnly; SameSite=Lax; Path=/",
    );
    assert_eq!(record.name.as_deref(), Some("__Host-sid"));
    assert_eq!(record.effect, Effect::Session);
    assert_eq!(record.status, Status::Pass);
    assert!(record.notes.is_empty());
    assert_eq!((record.domain, record.path), (None, PathScope::Root));
    let (finding, _) = collect(
        "https://example.test/",
        &["__Host-sid=x; Secure; HttpOnly; SameSite=Strict; Path=/"],
    );
    assert_eq!(
        (finding.id, finding.status, finding.detail_key),
        ("cookies", Status::Pass, "detail.cookies")
    );
}

#[test]
fn the_prefix_examples_of_the_specification_are_rejected_or_accepted_alike() {
    let site = "https://site.example/";
    for (field, expected) in [
        (
            "__Secure-SID=12345; Domain=site.example",
            CookieNote::RejectedSecurePrefix,
        ),
        (
            "__secure-SID=12345; Domain=site.example",
            CookieNote::RejectedSecurePrefix,
        ),
        (
            "__SECURE-SID=12345; Domain=site.example",
            CookieNote::RejectedSecurePrefix,
        ),
        ("__Host-SID=12345", CookieNote::RejectedHostPrefix),
        ("__host-SID=12345; Secure", CookieNote::RejectedHostPrefix),
        (
            "__host-SID=12345; Domain=site.example",
            CookieNote::RejectedHostPrefix,
        ),
        (
            "__HOST-SID=12345; Domain=site.example; Path=/",
            CookieNote::RejectedHostPrefix,
        ),
        (
            "__Host-SID=12345; Secure; Domain=site.example; Path=/",
            CookieNote::RejectedHostPrefix,
        ),
        (
            "__host-SID=12345; Secure; Domain=site.example; Path=/",
            CookieNote::RejectedHostPrefix,
        ),
        (
            "__HOST-SID=12345; Secure; Domain=site.example; Path=/",
            CookieNote::RejectedHostPrefix,
        ),
    ] {
        assert_eq!(rejection(&one(site, field)), Some(expected), "{field}");
    }
    for field in [
        "__Secure-SID=12345; Domain=site.example; Secure",
        "__secure-SID=12345; Domain=site.example; Secure",
        "__SECURE-SID=12345; Domain=site.example; Secure",
        "__Host-SID=12345; Secure; Path=/",
        "__host-SID=12345; Secure; Path=/",
        "__HOST-SID=12345; Secure; Path=/",
    ] {
        assert_eq!(rejection(&one(site, field)), None, "{field}");
    }
    assert_eq!(
        rejection(&one(
            "http://site.example/",
            "__Secure-SID=12345; Domain=site.example; Secure"
        )),
        Some(CookieNote::RejectedSecureOverHttp)
    );
    // An invalid Path still adds a Path attribute with the default path.
    assert_eq!(
        rejection(&one("https://site.example/x", "__Host-a=b; Secure; Path=")),
        None
    );
    assert_eq!(
        rejection(&one(
            "https://site.example/x/y",
            "__Host-a=b; Secure; Path="
        )),
        Some(CookieNote::RejectedHostPrefix)
    );
}

#[test]
fn every_rejection_names_one_reason_in_the_order_browsers_apply_them() {
    let host = "https://www.example.test/";
    let long_value = "v".repeat(4095);
    for (field, expected) in [
        (
            "a=b; SameSite=None; HttpOnly",
            CookieNote::RejectedSameSiteNone,
        ),
        ("a=b; Secure; Domain=other.test", CookieNote::RejectedDomain),
        (
            "a=b; Secure; Domain=ww.example.test",
            CookieNote::RejectedDomain,
        ),
        (
            "a=b; Secure; Domain=www.example.test.",
            CookieNote::RejectedDomain,
        ),
        ("=", CookieNote::RejectedEmpty),
        ("", CookieNote::RejectedEmpty),
        ("  ; Secure", CookieNote::RejectedEmpty),
        ("__Host-private-canary", CookieNote::RejectedNamelessPrefix),
        ("__Http-private-canary", CookieNote::RejectedNamelessPrefix),
        ("__Http-a=b; Secure", CookieNote::RejectedHttpPrefix),
        ("__http-a=b; HttpOnly", CookieNote::RejectedHttpPrefix),
        (
            "__Host-Http-a=b; Secure; Path=/",
            CookieNote::RejectedHttpPrefix,
        ),
        // The longer prefix asks for everything the shorter one does.
        (
            "__Host-Http-a=b; Secure; HttpOnly; Path=/app",
            CookieNote::RejectedHostPrefix,
        ),
        (
            "=__secure-private-canary; Secure",
            CookieNote::RejectedNamelessPrefix,
        ),
        // Size comes before the other checks.
        (
            &format!("ab={long_value}; SameSite=None"),
            CookieNote::RejectedSize,
        ),
    ] {
        let record = one(host, field);
        assert_eq!(rejection(&record), Some(expected), "{field}");
        assert_eq!((record.status, record.notes.len()), (Status::Warning, 1));
        assert_eq!(record.seconds, None);
    }
    assert_eq!(rejection(&one(host, &format!("a={long_value}"))), None);
    let control = record(&url(host), b"a=b\x01; Secure", NOW);
    assert_eq!(rejection(&control), Some(CookieNote::RejectedCharacters));
    assert_eq!(control.name, None);
    let foreign = record(&url(host), b"a=b; Secure; Domain=exampl\xC3\xA9.test", NOW);
    assert_eq!(rejection(&foreign), Some(CookieNote::RejectedDomain));
    assert_eq!(foreign.domain, None);
    assert_eq!(
        rejection(&one("http://example.test/", "a=b; Secure")),
        Some(CookieNote::RejectedSecureOverHttp)
    );
}

#[test]
fn domain_scope_follows_domain_matching_without_keeping_unmatched_values() {
    let shared = one(
        "https://www.example.test/",
        "a=b; Secure; HttpOnly; SameSite=Lax; Domain=.EXAMPLE.test",
    );
    assert_eq!(shared.domain.as_deref(), Some("example.test"));
    assert_eq!(shared.notes, [CookieNote::SharedWithSubdomains]);
    assert_eq!(shared.status, Status::Review);
    for field in [
        "a=b; Domain=",
        "a=b; Domain=.",
        &format!("a=b; Domain={}", "x".repeat(1025)),
    ] {
        assert_eq!(
            one("https://www.example.test/", field).domain,
            None,
            "{field}"
        );
    }
    let top = one(
        "https://www.example.test/",
        "a=b; Secure; HttpOnly; SameSite=Lax; Domain=test",
    );
    assert_eq!(
        top.notes,
        [CookieNote::SharedWithSubdomains, CookieNote::DomainTopLevel]
    );
    let local = one(
        "https://localhost/",
        "a=b; Secure; HttpOnly; SameSite=Lax; Domain=localhost",
    );
    assert_eq!(local.notes, [CookieNote::SharedWithSubdomains]);
    let ip = one(
        "https://127.0.0.1/",
        "a=b; Secure; HttpOnly; SameSite=Lax; Domain=127.0.0.1",
    );
    assert_eq!(
        (ip.domain, ip.notes.len(), ip.status),
        (None, 0, Status::Pass)
    );
    // A Domain still clears the host-only flag that __Host- requires.
    assert_eq!(
        rejection(&one(
            "https://127.0.0.1/",
            "__Host-a=b; Secure; Path=/; Domain=127.0.0.1"
        )),
        Some(CookieNote::RejectedHostPrefix)
    );
    assert_eq!(
        rejection(&one("https://127.0.0.1/", "a=b; Domain=0.0.1")),
        Some(CookieNote::RejectedDomain)
    );
}

#[test]
fn lifetime_follows_max_age_before_expires_and_the_400_day_limit() {
    let site = "https://example.test/";
    let lifetime = |field: &str| {
        let r = one(
            site,
            &format!("a=b; Secure; HttpOnly; SameSite=Lax; {field}"),
        );
        (r.effect, r.seconds, r.notes, r.status)
    };
    assert_eq!(
        lifetime("Max-Age=3600"),
        (Effect::Persistent, Some(3600), vec![], Status::Pass)
    );
    assert_eq!(
        lifetime("Max-Age=99999999999999999999999"),
        (
            Effect::Persistent,
            Some(MAX_LIFETIME_SECONDS),
            vec![CookieNote::LifetimeCapped],
            Status::Pass
        )
    );
    assert_eq!(
        lifetime("Max-Age=34560001"),
        (
            Effect::Persistent,
            Some(MAX_LIFETIME_SECONDS),
            vec![CookieNote::LifetimeCapped],
            Status::Pass
        )
    );
    assert_eq!(lifetime("Max-Age=34560000").1, Some(MAX_LIFETIME_SECONDS));
    for removal in [
        "Max-Age=0",
        "Max-Age=-1",
        "Max-Age=-0",
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "Expires=Fri, 15 Jan 2027 08:00:00 GMT",
    ] {
        assert_eq!(
            lifetime(removal),
            (Effect::Removal, None, vec![], Status::Info),
            "{removal}"
        );
    }
    assert_eq!(
        lifetime("Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT").0,
        Effect::Persistent
    );
    assert_eq!(
        lifetime("Expires=Sat, 16 Jan 2027 08:00:00 GMT").1,
        Some(86_400)
    );
    assert_eq!(
        lifetime("Expires=Mon, 01 Jan 2040 00:00:00 GMT").2,
        [CookieNote::LifetimeCapped]
    );
    assert_eq!(lifetime("Max-Age=10; Max-Age=20").1, Some(20));
    for ignored in [
        "Max-Age=abc",
        "Max-Age=+5",
        "Max-Age=",
        "Max-Age=-",
        "Expires=soon",
    ] {
        assert_eq!(
            lifetime(ignored),
            (
                Effect::Session,
                None,
                vec![CookieNote::LifetimeIgnored],
                Status::Pass
            ),
            "{ignored}"
        );
    }
    assert_eq!(
        lifetime("Max-Age=10; Max-Age=x"),
        (
            Effect::Persistent,
            Some(10),
            vec![CookieNote::LifetimeIgnored],
            Status::Pass
        )
    );
    // A removal is not judged by its other attributes.
    let removal = one("http://example.test/", "a=; Max-Age=0");
    assert_eq!((removal.effect, removal.notes.len()), (Effect::Removal, 0));
}

#[test]
fn attributes_follow_the_last_value_and_report_their_weaknesses() {
    let site = "https://example.test/";
    let notes = |field: &str| one(site, field).notes;
    assert_eq!(
        notes("a=b"),
        [
            CookieNote::NotSecure,
            CookieNote::ScriptReadable,
            CookieNote::SameSiteAbsent
        ]
    );
    assert_eq!(
        one("http://example.test/", "a=b; HttpOnly; SameSite=Lax").notes,
        [CookieNote::SetOverHttp]
    );
    assert!(notes("a=b; Secure=false; HTTPONLY; samesite=STRICT").is_empty());
    assert!(notes("a=b; Secure; HttpOnly; SameSite=Strict; SameSite=Lax").is_empty());
    assert_eq!(
        notes("a=b; Secure; HttpOnly; SameSite=Strict; SameSite=Bogus"),
        [CookieNote::SameSiteUnrecognized]
    );
    assert_eq!(
        notes("a=b; Secure; HttpOnly; SameSite=none"),
        [CookieNote::SameSiteNone]
    );
    let record = one(site, "a=b; Secure; SameSite=Lax");
    assert_eq!((record.status, record.http_only), (Status::Review, false));
    assert_eq!(one(site, "a=b").status, Status::Warning);
    for (target, field, expected) in [
        (site, "a=b; Path=/app", PathScope::Specific),
        (
            "https://example.test/a/b",
            "a=b; Path=app",
            PathScope::Specific,
        ),
        ("https://example.test/a", "a=b; Path=app", PathScope::Root),
        ("https://example.test/a/b", "a=b", PathScope::Specific),
        ("https://example.test/a/b", "a=b; Path=/", PathScope::Root),
    ] {
        assert_eq!(one(target, field).path, expected, "{target} {field}");
    }
}

#[test]
fn names_are_shown_only_when_short_printable_ascii_and_values_never() {
    assert_eq!(
        one("https://e.test/", &format!("{}=v", "n".repeat(64)))
            .name
            .map(|n| n.len()),
        Some(64)
    );
    assert_eq!(
        one("https://e.test/", &format!("{}=v", "n".repeat(65))).name,
        None
    );
    assert_eq!(
        record(&url("https://e.test/"), "n\u{e9}=v".as_bytes(), NOW).name,
        None
    );
    assert_eq!(
        one("https://e.test/", "  my name  = v").name.as_deref(),
        Some("my name")
    );
    assert_eq!(
        one("https://e.test/", "private-canary").name.as_deref(),
        Some("")
    );
    let (_, settings) = collect(
        "https://e.test/",
        &[
            "session=private-canary; Secure",
            "private-canary",
            "=private-canary",
            "x=private-canary; Domain=private-canary.test",
            "y=1; Path=/private-canary",
        ],
    );
    let json = serde_json::to_string(&settings).unwrap();
    assert!(!json.contains("private-canary"), "{json}");
    for language in [Language::En, Language::Pl] {
        for (label, value) in settings.display_rows("cookies", language) {
            assert!(!label.contains("private-canary") && !value.contains("private-canary"));
        }
    }
}

#[test]
fn the_report_keeps_a_bounded_prefix_while_the_result_counts_every_field() {
    let mut fields: Vec<String> = (0..29)
        .map(|i| format!("c{i}=v; Secure; HttpOnly; SameSite=Lax"))
        .collect();
    fields.push("late=v; SameSite=None".into());
    let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
    let (finding, settings) = collect("https://example.test/", &fields);
    let cookies = settings.cookies.as_ref().unwrap();
    assert_eq!((cookies.observed, cookies.records.len()), (30, MAX_RECORDS));
    assert_eq!(cookies.records[23].name.as_deref(), Some("c23"));
    assert_eq!(
        (finding.status, finding.detail_key),
        (Status::Warning, "detail.cookiesRejected")
    );
    let rows = settings.display_rows("cookies", Language::En);
    assert_eq!(rows[1], ("Not listed (report limit)".into(), "6".into()));
    let label = "a".repeat(60);
    let host = format!("{label}.{label}.{label}.test");
    let long: Vec<String> = (0..10)
        .map(|i| format!("{}{i:02}=v; Domain={host}", "n".repeat(62)))
        .chain(["s=v".to_owned()])
        .collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    let (_, settings) = collect(&format!("https://{host}/"), &long);
    let cookies = settings.cookies.unwrap();
    assert_eq!((cookies.observed, cookies.records.len()), (11, 8));
    assert!(
        cookies
            .records
            .iter()
            .all(|r| r.name.as_ref().unwrap().len() == 64)
    );
}

#[test]
fn a_cookie_that_keeps_somebody_signed_in_is_known_by_its_whole_name() {
    let site = "https://example.test/";
    let note = |name: &str, rest: &str| {
        let record = one(site, &format!("{name}=v; SameSite=Lax; Path=/{rest}"));
        assert_ne!(record.effect, Effect::Rejected, "{name}");
        let known = record.notes.contains(&CookieNote::SessionReadable);
        assert_ne!(
            known,
            record.notes.contains(&CookieNote::ScriptReadable),
            "{name} gets one note about scripts"
        );
        known
    };
    let hash = "0123456789abcdef0123456789abcdef";
    let drupal = [format!("SESS{hash}"), format!("SSESS{hash}")];
    let laravel = format!("remember_web_{hash}");
    for name in [
        "PHPSESSID",
        "phpsessid",
        "connect.sid",
        "ASP.NET_SessionId",
        "ASPSESSIONIDQQABCDEF",
        "wordpress_logged_in_abc",
        "__Host-session",
        "__Secure-next-auth.session-token",
        &laravel,
        &drupal[0],
        &drupal[1],
    ] {
        assert!(note(name, "; Secure"), "{name}");
    }
    // Names that only look alike, and those a script has to read.
    for name in [
        "session_hint",
        "my-PHPSESSID",
        "SESSION_LANGUAGE",
        "XSRF-TOKEN",
        "csrftoken",
        "wordpress_test_cookie",
        "SESS0123",
        "_ga",
    ] {
        assert!(!note(name, "; Secure"), "{name}");
    }
    let protected = one(site, "PHPSESSID=v; Secure; HttpOnly; SameSite=Lax");
    assert!(protected.notes.is_empty());
    assert!(
        one(
            site,
            "__Host-Http-a=b; Secure; HttpOnly; SameSite=Lax; Path=/"
        )
        .notes
        .is_empty()
    );
}

#[test]
fn the_check_result_puts_ignored_cookies_first_and_says_when_none_were_set() {
    let site = "https://example.test/";
    let good = "g=v; Secure; HttpOnly; SameSite=Lax";
    for (fields, expected) in [
        (vec![], (Status::NotApplicable, "detail.cookiesNone")),
        (vec![good], (Status::Pass, "detail.cookies")),
        (
            vec!["r=; Max-Age=0"],
            (Status::Info, "detail.cookiesRemoval"),
        ),
        (
            vec![good, "r=; Max-Age=0"],
            (Status::Pass, "detail.cookies"),
        ),
        (
            vec![good, "s=v; Secure; SameSite=Lax"],
            (Status::Review, "detail.cookiesReview"),
        ),
        (
            vec!["s=v; Secure; SameSite=Lax", "n=v; HttpOnly; SameSite=Lax"],
            (Status::Warning, "detail.cookiesUnencrypted"),
        ),
        (
            vec![good, "PHPSESSID=v; Secure; SameSite=Lax"],
            (Status::Warning, "detail.cookiesSession"),
        ),
        // A cookie anyone on the network can read says more than one scripts can.
        (
            vec!["PHPSESSID=v; Secure; SameSite=Lax", "n=v; HttpOnly"],
            (Status::Warning, "detail.cookiesUnencrypted"),
        ),
        (
            vec!["n=v", "x=v; SameSite=None"],
            (Status::Warning, "detail.cookiesRejected"),
        ),
    ] {
        let (finding, settings) = collect(site, &fields);
        assert_eq!((finding.status, finding.detail_key), expected, "{fields:?}");
        assert_eq!(settings.cookies.is_some(), !fields.is_empty());
        assert_eq!(
            finding.guidance_key,
            crate::checks::guidance_key("cookies", expected.1)
        );
    }
}

#[test]
fn a_saved_inventory_must_be_one_this_audit_could_produce() {
    let (_, settings) = collect(
        "https://www.example.test/",
        &["a=v; Domain=example.test; Max-Age=60", "b=v; SameSite=None"],
    );
    let valid = settings.cookies.unwrap();
    assert!(valid.valid());
    type Change = Box<dyn Fn(&mut CookieInventory)>;
    let cases: Vec<Change> = vec![
        Box::new(|c| c.observed = 0),
        Box::new(|c| c.observed = 1),
        Box::new(|c| c.observed = u16::try_from(MAX_OBSERVED + 1).unwrap()),
        Box::new(|c| c.records[0].seconds = None),
        Box::new(|c| c.records[0].seconds = Some(0)),
        Box::new(|c| c.records[0].seconds = Some(MAX_LIFETIME_SECONDS + 1)),
        Box::new(|c| c.records[0].effect = Effect::Session),
        Box::new(|c| c.records[1].notes.push(CookieNote::RejectedDomain)),
        Box::new(|c| c.records[1].effect = Effect::Session),
        Box::new(|c| c.records[0].notes.push(CookieNote::RejectedDomain)),
        Box::new(|c| {
            let note = c.records[0].notes[0];
            c.records[0].notes.push(note);
        }),
        Box::new(|c| c.records[0].name = Some("a\u{7}".into())),
        Box::new(|c| c.records[0].name = Some(" a".into())),
        Box::new(|c| c.records[0].name = Some("n".repeat(65))),
        Box::new(|c| c.records[0].domain = Some("Example.test".into())),
        Box::new(|c| c.records[0].domain = Some(".example.test".into())),
        Box::new(|c| c.records[0].domain = Some(String::new())),
        Box::new(|c| c.records[0].domain = Some("x/y".into())),
        Box::new(|c| c.records[0].status = Status::NotApplicable),
        Box::new(|c| {
            let first = c.records[0].clone();
            c.records = vec![first; MAX_RECORDS + 1];
            c.observed = 100;
        }),
    ];
    for (index, change) in cases.iter().enumerate() {
        let mut changed = valid.clone();
        change(&mut changed);
        assert!(!changed.valid(), "case {index} must be rejected");
    }
}

#[test]
fn people_read_each_cookie_with_its_attributes_and_notes_in_both_languages() {
    let (_, settings) = collect(
        "https://www.example.test/",
        &[
            "sid=v; Domain=example.test; Max-Age=2592000; Path=/app",
            "=v",
        ],
    );
    let rows = settings.display_rows("cookies", Language::En);
    assert_eq!(rows[0], ("Set-Cookie fields".into(), "2".into()));
    assert_eq!(rows[1].0, "sid");
    let lines: Vec<_> = rows[1].1.lines().collect();
    assert_eq!(
        lines,
        [
            "▲ To fix",
            "Secure: No, HttpOnly: No, SameSite: Not set",
            "Sent to: example.test and its subdomains, one path only",
            "Lifetime: 2592000\u{a0}s (30\u{a0}d)",
            "- No Secure: the browser also sends it over plain HTTP.",
            "- No HttpOnly: scripts on the page can read it.",
            "- No SameSite: browsers apply different defaults, and some send it with requests from other sites.",
            "- Domain is set: every subdomain receives it and can replace it.",
        ]
    );
    assert_eq!(rows[2].0, "(no name)");
    let pl = Language::Pl;
    let polish = settings.display_rows("cookies", pl);
    assert_eq!(polish[2].0, pl.text("cookie.noName"));
    assert_ne!(polish[2].0, rows[2].0);
    let scope = pl.text("cookie.pathSpecific").replace(
        "{scope}",
        &pl.text("cookie.domainScope")
            .replace("{domain}", "example.test"),
    );
    let scope_line = pl.text("cookie.scopeLine").replace("{scope}", &scope);
    assert!(polish[1].1.lines().any(|line| line == scope_line));
}
