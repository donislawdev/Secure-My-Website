use super::*;
use reqwest::header::{HeaderName, HeaderValue};

fn headers(fields: &[(&str, &[u8])]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value).unwrap(),
        );
    }
    map
}

/// Each response in order, the last one final.
fn collect(responses: &[&[(&str, &[u8])]]) -> (Finding, ObservedSettings) {
    let mut collector = Collector::default();
    for (i, fields) in responses.iter().enumerate() {
        collector.observe(&headers(fields), i + 1 == responses.len());
    }
    let mut settings = ObservedSettings::default();
    let finding = collector.finish(&mut settings);
    if let Some(inventory) = &settings.disclosure {
        assert!(inventory.valid(), "an audit must produce a valid inventory");
    }
    (finding, settings)
}

fn records(settings: &ObservedSettings) -> Vec<(&str, Option<&str>, Reveals, bool)> {
    settings
        .disclosure
        .as_ref()
        .map(|inventory| {
            inventory
                .records
                .iter()
                .map(|r| {
                    (
                        r.header.as_str(),
                        r.value.as_deref(),
                        r.reveals,
                        r.final_response,
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_catalog_holds_the_owasp_list_as_distinct_valid_header_names() {
    // The generator meta element closes the list, under a name no header can have.
    let (generator, catalog) = catalog().split_last().unwrap();
    assert_eq!(generator.name, GENERATOR);
    assert!(generator.kind == Kind::Software);
    assert!(HeaderName::from_bytes(GENERATOR.as_bytes()).is_err());
    assert_eq!(catalog.len(), 88);
    assert_eq!(catalog[0].name, "Server");
    assert_eq!(catalog[1].name, "X-Powered-By");
    let software = catalog.iter().filter(|e| e.kind == Kind::Software).count();
    assert_eq!(software, 28);
    // Software headers come first, so they lead the list of one response.
    assert!(
        catalog[..software]
            .iter()
            .all(|entry| entry.kind == Kind::Software)
    );
    for (i, entry) in catalog.iter().enumerate() {
        assert!(
            HeaderName::from_bytes(entry.name.as_bytes()).is_ok(),
            "{}",
            entry.name
        );
        assert!(
            !catalog[..i]
                .iter()
                .any(|earlier| earlier.name.eq_ignore_ascii_case(&entry.name)),
            "{}",
            entry.name
        );
    }
}

#[test]
fn the_generator_meta_element_joins_the_headers_and_names_a_version() {
    let mut collector = Collector::default();
    collector.observe(&headers(&[("Server", b"nginx")]), true);
    collector.observe_generator("WordPress 6.1");
    // The same content in a header of another name stays a separate record.
    collector.observe_generator("WordPress 6.1");
    let mut settings = ObservedSettings::default();
    let finding = collector.finish(&mut settings);
    assert_eq!(
        (finding.status, finding.detail_key),
        (Status::Review, "detail.disclosureVersion")
    );
    let inventory = settings.disclosure.unwrap();
    assert!(inventory.valid());
    assert_eq!(
        records(&ObservedSettings {
            disclosure: Some(inventory.clone()),
            ..ObservedSettings::default()
        }),
        [
            ("Server", Some("nginx"), Reveals::Software, true),
            (GENERATOR, Some("WordPress 6.1"), Reveals::Version, true),
        ]
    );
    // Content the report cannot show still counts, without its value.
    let mut collector = Collector::default();
    collector.observe_generator("Caf\u{e9} CMS");
    let mut settings = ObservedSettings::default();
    assert_eq!(
        collector.finish(&mut settings).detail_key,
        "detail.disclosureSoftware"
    );
    assert_eq!(settings.disclosure.unwrap().records[0].value, None);
}

#[test]
fn versions_follow_product_syntax_and_comments_hold_only_whole_words() {
    for (value, expected) in [
        ("nginx/1.24.0", true),
        ("Apache/2.4.58 (Ubuntu) OpenSSL/3.0.2", true),
        ("Microsoft-IIS/10.0", true),
        ("PHP/8.2.1", true),
        ("Jetty(9.4.43.v20210629)", true),
        ("Drupal 10 (https://www.drupal.org)", true),
        ("Phusion Passenger(R) 6.0.18", true),
        ("4.0.30319", true),
        ("Kestrel v8", true),
        ("Werkzeug/3.0.1 Python/3.12.0", true),
        ("Liferay Community Edition Portal 7.0.4 GA5", true),
        ("nginx", false),
        ("cloudflare", false),
        ("AmazonS3", false),
        ("ECS (dcb/7F84)", false),
        ("Next.js", false),
        ("ASP.NET", false),
        ("Apache/stable", false),
        ("Vercel", false),
        ("Oracle-HTTP-Server-11g", false),
        ("", false),
    ] {
        assert_eq!(names_version(value.as_bytes()), expected, "{value}");
    }
}

#[test]
fn no_inspected_header_passes_without_an_inventory() {
    let (finding, settings) = collect(&[&[
        ("content-type", b"text/html"),
        ("via", b"1.1 varnish"),
        ("x-cache", b"HIT"),
    ]]);
    assert_eq!(
        (
            finding.id,
            finding.status,
            finding.detail_key,
            finding.title_key
        ),
        (
            "disclosure",
            Status::Pass,
            "detail.disclosureNone",
            "check.disclosure"
        )
    );
    assert_eq!(finding.guidance_key, "guidance.disclosureNone");
    assert!(settings.disclosure.is_none());
}

#[test]
fn a_version_needs_review_and_names_alone_are_information() {
    let (finding, settings) =
        collect(&[&[("x-powered-by", b"Express"), ("server", b"nginx/1.24.0")]]);
    assert_eq!(
        (finding.status, finding.detail_key, finding.guidance_key),
        (
            Status::Review,
            "detail.disclosureVersion",
            "guidance.disclosure"
        )
    );
    // Catalog order, whatever order the response used.
    assert_eq!(
        records(&settings),
        [
            ("Server", Some("nginx/1.24.0"), Reveals::Version, true),
            ("X-Powered-By", Some("Express"), Reveals::Software, true),
        ]
    );
    let (finding, settings) = collect(&[&[
        ("server", b"  cloudflare\t"),
        ("x-envoy-upstream-service-time", b"12"),
    ]]);
    assert_eq!(
        (finding.status, finding.detail_key, finding.guidance_key),
        (
            Status::Info,
            "detail.disclosureSoftware",
            "guidance.disclosureSoftware"
        )
    );
    assert_eq!(
        records(&settings),
        [
            ("Server", Some("cloudflare"), Reveals::Software, true),
            (
                "X-Envoy-Upstream-Service-Time",
                None,
                Reveals::Component,
                true
            ),
        ]
    );
}

#[test]
fn component_values_are_never_kept_and_empty_software_values_reveal_nothing() {
    let (finding, settings) = collect(&[&[
        ("server", b""),
        ("x-powered-by", b" \t "),
        ("x-backend-server", b"app-03.internal.example"),
        ("x-beserver", b"EXCH-01.corp.example"),
        ("$wsep", b""),
    ]]);
    assert_eq!(finding.status, Status::Info);
    assert_eq!(
        records(&settings),
        [
            ("$wsep", None, Reveals::Component, true),
            ("X-BEServer", None, Reveals::Component, true),
        ]
    );
    let json = serde_json::to_string(&settings.disclosure).unwrap();
    assert!(
        !json.contains("EXCH-01") && !json.contains("app-03"),
        "{json}"
    );
    let (finding, settings) = collect(&[&[("server", b"")]]);
    assert_eq!(finding.status, Status::Pass);
    assert!(settings.disclosure.is_none());
}

#[test]
fn long_or_unprintable_values_are_withheld_but_still_assessed() {
    let shown = format!("nginx/1.{}", "0".repeat(MAX_VALUE_BYTES - 8));
    let long = format!("{shown}0");
    assert_eq!((shown.len(), long.len()), (256, 257));
    let (finding, settings) = collect(&[&[
        ("server", shown.as_bytes()),
        ("x-powered-by", long.as_bytes()),
        ("x-generator", b"Caf\xe9 CMS 2"),
        ("x-cms", b"Caf\xe9"),
    ]]);
    assert_eq!(finding.status, Status::Review);
    assert_eq!(
        records(&settings),
        [
            ("Server", Some(shown.as_str()), Reveals::Version, true),
            ("X-Powered-By", None, Reveals::Version, true),
            ("X-Generator", None, Reveals::Version, true),
            ("X-CMS", None, Reveals::Software, true),
        ]
    );
}

#[test]
fn every_response_counts_and_repeats_merge_into_the_first_record() {
    let (finding, settings) = collect(&[
        &[
            ("server", b"Apache/2.2.15 (CentOS)"),
            ("x-b3-traceid", b"463ac35c9f6413ad"),
        ],
        &[
            ("server", b"cloudflare"),
            ("server", b"cloudflare"),
            ("x-b3-traceid", b"a2fb4a1d1a96d312"),
        ],
    ]);
    // The redirect alone showed the version, and it still counts.
    assert_eq!(finding.status, Status::Review);
    assert_eq!(
        records(&settings),
        [
            (
                "Server",
                Some("Apache/2.2.15 (CentOS)"),
                Reveals::Version,
                false
            ),
            ("X-B3-TraceId", None, Reveals::Component, true),
            ("Server", Some("cloudflare"), Reveals::Software, true),
        ]
    );
    assert_eq!(settings.disclosure.as_ref().unwrap().observed, 3);
    let (_, settings) = collect(&[&[("server", b"nginx")], &[("server", b"nginx")]]);
    assert_eq!(
        records(&settings),
        [("Server", Some("nginx"), Reveals::Software, true)]
    );
}

#[test]
fn the_report_keeps_a_prefix_within_the_budget_and_counts_the_rest() {
    let values: Vec<String> = (0..30).map(|i| format!("Build{i}")).collect();
    let fields: Vec<(&str, &[u8])> = values
        .iter()
        .map(|value| ("x-framework", value.as_bytes()))
        .chain(std::iter::once(("server", &b"nginx/1.25.3"[..])))
        .collect();
    let (finding, settings) = collect(&[&fields]);
    let inventory = settings.disclosure.as_ref().unwrap();
    assert_eq!(
        (inventory.observed, inventory.records.len()),
        (31, MAX_RECORDS)
    );
    assert_eq!(inventory.records[0].header, "Server");
    assert_eq!(finding.status, Status::Review);

    // Nine values of 256 bytes exceed the text budget. A short value after
    // them is counted but not listed, so the list stays a prefix.
    let long: Vec<String> = (0..9)
        .map(|i| format!("{i}{}", "x".repeat(MAX_VALUE_BYTES - 1)))
        .collect();
    let fields: Vec<(&str, &[u8])> = long
        .iter()
        .map(|value| ("x-framework", value.as_bytes()))
        .chain(std::iter::once(("x-turbo-charged-by", &b"Tiny"[..])))
        .collect();
    let (_, settings) = collect(&[&fields]);
    let inventory = settings.disclosure.as_ref().unwrap();
    assert_eq!((inventory.observed, inventory.records.len()), (10, 8));
    assert!(inventory.records.iter().all(|r| r.header == "X-Framework"));
}

#[test]
fn the_reader_rejects_records_an_audit_cannot_produce() {
    let record = |header: &str, value: Option<&str>, reveals| DisclosureRecord {
        header: header.into(),
        value: value.map(Into::into),
        reveals,
        final_response: true,
    };
    let inventory = |records: Vec<DisclosureRecord>| DisclosureInventory {
        observed: u16::try_from(records.len()).unwrap(),
        records,
    };
    let valid = inventory(vec![
        record("Server", Some("nginx/1.24.0"), Reveals::Version),
        record("Server", None, Reveals::Software),
        record("Server", None, Reveals::Software),
        record("X-Kong-Request-Id", None, Reveals::Component),
    ]);
    assert!(valid.valid());
    for records in [
        vec![],
        vec![record("X-Unknown", Some("a"), Reveals::Software)],
        vec![record("server", Some("nginx"), Reveals::Software)],
        vec![record("Server", Some("nginx"), Reveals::Component)],
        vec![record("Server", Some(""), Reveals::Software)],
        vec![record("Server", Some(" nginx"), Reveals::Software)],
        vec![record("Server", Some("caf\u{e9}"), Reveals::Software)],
        vec![record(
            "Server",
            Some("a".repeat(257).as_str()),
            Reveals::Software,
        )],
        vec![record("X-BEServer", Some("EXCH"), Reveals::Component)],
        vec![record("X-BEServer", None, Reveals::Software)],
        vec![
            record("Server", Some("nginx"), Reveals::Software),
            record("Server", Some("nginx"), Reveals::Software),
        ],
        vec![
            record("X-BEServer", None, Reveals::Component),
            record("X-BEServer", None, Reveals::Component),
        ],
        (0..9)
            .map(|i| {
                record(
                    "X-Framework",
                    Some(format!("{i}{}", "x".repeat(255)).as_str()),
                    Reveals::Version,
                )
            })
            .collect(),
        (0..25)
            .map(|i| {
                record(
                    "X-Framework",
                    Some(i.to_string().as_str()),
                    Reveals::Version,
                )
            })
            .collect(),
    ] {
        assert!(!inventory(records.clone()).valid(), "{records:?}");
    }
    let mut more_listed = valid.clone();
    more_listed.observed = 3;
    assert!(!more_listed.valid());
    let mut too_many = valid.clone();
    too_many.observed = u16::try_from(MAX_OBSERVED + 1).unwrap();
    assert!(!too_many.valid());
}

#[test]
fn display_rows_show_the_value_or_why_it_is_missing_and_redirect_only_fields() {
    let (_, settings) = collect(&[
        &[("x-powered-by", b"PHP/8.2.1")],
        &[("server", b"nginx"), ("x-varnish-server", b"cache-7")],
    ]);
    let rows = settings.display_rows("disclosure", Language::En);
    let t = |key| Language::En.text(key);
    assert_eq!(
        rows,
        [
            (t("disclosure.fields").to_owned(), "3".to_owned()),
            (
                "X-Powered-By".to_owned(),
                format!(
                    "PHP/8.2.1\n{}\n{}",
                    t("disclosure.version"),
                    t("disclosure.redirectOnly")
                )
            ),
            (
                "Server".to_owned(),
                format!("nginx\n{}", t("disclosure.software"))
            ),
            (
                "X-Varnish-Server".to_owned(),
                format!(
                    "{}\n{}",
                    t("disclosure.valueNotKept"),
                    t("disclosure.component")
                )
            ),
        ]
    );
    for row in &rows {
        assert!(!row.0.starts_with("disclosure.") && !row.1.contains("disclosure."));
    }
}
