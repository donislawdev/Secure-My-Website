mod support;
use support::*;

use header_audit::{
    Report, Status, evaluate,
    export::{ExportError, ReportFormat},
    text::Language,
};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};
use std::fs;

fn report() -> Report {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/html"));
    headers.insert(
        "set-cookie",
        HeaderValue::from_static("session=private-canary"),
    );
    let url = Url::parse("https://example.test/private-path?token=private-canary").unwrap();
    Report {
        settings: Default::default(),
        http_version: None,
        http3_probe: header_audit::protocol::Http3Probe::NotTested,
        authentication: header_audit::auth::RequestAuthentication::None,
        origin: url.origin().ascii_serialization(),
        http_status: 200,
        redirects_followed: 0,
        redirect_stopped: false,
        header_count: headers.len(),
        elapsed_ms: 12,
        findings: evaluate(&url, 200, &headers, false).unwrap(),
    }
}

#[test]
fn json_export_keeps_the_original_schema_and_does_not_translate_data() {
    let report = report();
    let en = render_report(&report, ReportFormat::Json, Language::En).unwrap();
    let pl = render_report(&report, ReportFormat::Json, Language::Pl).unwrap();
    assert_eq!(en, pl);
    let value: serde_json::Value = serde_json::from_slice(&en).unwrap();
    assert_eq!(value["schemaVersion"], 3);
    assert_eq!(value["authentication"], "none");
    assert_eq!(value["entries"][0]["address"], "https://example.test/");
    let saved = &value["entries"][0]["report"];
    assert_eq!(*saved, serde_json::to_value(&report).unwrap());
    for (finding, encoded) in report
        .findings
        .iter()
        .zip(saved["findings"].as_array().unwrap())
    {
        assert_eq!(encoded["guidanceKey"], finding.guidance_key);
    }
    assert!(en.ends_with(b"\n"));
}

/// Every record at the report budget, with the longest names, domains and notes.
fn largest_cookie_inventory() -> header_audit::CookieInventory {
    use header_audit::{
        CookieChannel, CookieEffect, CookieInventory, CookieNote, CookiePath, CookieRecord,
        CookieSameSite,
    };
    let records: Vec<_> = (0..24)
        .map(|i| CookieRecord {
            name: Some(format!("{i:02}{}", "n".repeat(62))),
            channel: CookieChannel::Https,
            effect: CookieEffect::Persistent,
            seconds: Some(34_560_000),
            secure: false,
            http_only: false,
            same_site: CookieSameSite::Unrecognized,
            domain: Some(format!("{i:02}{}", "d".repeat(19))),
            path: CookiePath::Specific,
            status: Status::Warning,
            notes: vec![
                CookieNote::NotSecure,
                CookieNote::ScriptReadable,
                CookieNote::SameSiteUnrecognized,
                CookieNote::SharedWithSubdomains,
                CookieNote::DomainTopLevel,
                CookieNote::LifetimeCapped,
                CookieNote::LifetimeIgnored,
            ],
        })
        .collect();
    let text: usize = records
        .iter()
        .map(|r| r.name.as_ref().unwrap().len() + r.domain.as_ref().unwrap().len())
        .sum();
    assert_eq!(text, 2040);
    CookieInventory {
        observed: 768,
        records,
    }
}

/// Every directive and note, with the longest lifetimes.
fn largest_cache_policy() -> header_audit::CachePolicy {
    use header_audit::{CacheDirective, CacheNote, CachePolicy, CacheReuse};
    let longest = || CacheReuse::Reuses(u64::MAX.to_string());
    let directives: Vec<CacheDirective> = serde_json::from_value(serde_json::json!([
        "max-age",
        "s-maxage",
        "no-cache",
        "no-store",
        "private",
        "public",
        "must-revalidate",
        "proxy-revalidate",
        "must-understand",
        "no-transform",
        "immutable",
        "stale-while-revalidate",
        "stale-if-error"
    ]))
    .unwrap();
    let notes: Vec<CacheNote> = serde_json::from_value(serde_json::json!([
        "mustUnderstand",
        "qualifiedPrivate",
        "qualifiedNoCache",
        "repeated",
        "invalidLifetime",
        "unreadable",
        "staleWhileRevalidate",
        "staleIfError",
        "varyAll",
        "pragma"
    ]))
    .unwrap();
    CachePolicy {
        directives,
        other_directives: u16::MAX,
        browser: longest(),
        shared: longest(),
        shared_cookie: Some(longest()),
        notes,
    }
}

/// Every record at the report budget: values that JSON escapes to twice
/// their length, then the longest component names.
fn largest_disclosure_inventory() -> header_audit::DisclosureInventory {
    use header_audit::{DisclosureInventory, DisclosureRecord, DisclosureReveals};
    let mut records: Vec<_> = (0..8)
        .map(|i| DisclosureRecord {
            header: "OracleCommerceCloud-Version".into(),
            value: Some(format!("{i}{}", "\"".repeat(255))),
            reveals: DisclosureReveals::Version,
            final_response: false,
        })
        .collect();
    records.extend(
        [
            "X-Kubernetes-PF-PriorityLevel-UID",
            "X-Kubernetes-PF-FlowSchema-UI",
            "X-Datadog-Sampling-Priority",
            "X-Envoy-Upstream-Service-Time",
            "X-Atmosphere-tracking-id",
            "X-Atmosphere-first-request",
            "X-Envoy-External-Address",
            "X-Envoy-Original-Dst-Host",
            "X-Kong-Third-Party-Latency",
            "X-Kong-Response-Latency",
            "X-Kong-Upstream-Latency",
            "X-Kong-Upstream-Status",
            "X-OneAgent-JS-Injection",
            "X-Litespeed-Cache-Control",
            "X-Kong-Client-Latency",
            "X-Datadog-Parent-Id",
        ]
        .map(|header| DisclosureRecord {
            header: header.into(),
            value: None,
            reveals: DisclosureReveals::Component,
            final_response: false,
        }),
    );
    let text: usize = records
        .iter()
        .filter_map(|r| r.value.as_ref())
        .map(String::len)
        .sum();
    assert_eq!((records.len(), text), (24, 2048));
    DisclosureInventory {
        observed: 768,
        records,
    }
}

/// Every file found at the origin and in a long folder, the most paths of the
/// user at their longest, each found, and the most folders of the page's files
/// and maps of its scripts at their longest, each found.
fn largest_exposed_files(origin: &str) -> header_audit::exposed_files::ExposedFiles {
    use header_audit::exposed_files::{
        ExposedFiles, FILES, FileAnswer, FileResult, Folder, MAX_LISTING_FOLDERS,
        MAX_PAGE_PATH_BYTES, MAX_SOURCE_MAPS, MissingPage, PagePaths, PageResult,
        own::{MAX_OWN_PATH_BYTES, MAX_OWN_PATHS},
    };
    let found = |path: &str| FileAnswer {
        path: path.to_owned(),
        status: Some(200),
        result: FileResult::Found {},
    };
    let missing_page = MissingPage {
        status: Some(404),
        result: PageResult::Other {},
    };
    let own: Vec<String> = (0..MAX_OWN_PATHS)
        .map(|index| format!("/{index:03}{}", "a".repeat(MAX_OWN_PATH_BYTES - 4)))
        .collect();
    assert!(own.iter().all(|path| path.len() == MAX_OWN_PATH_BYTES));
    let files: Vec<_> = FILES.iter().map(|file| found(file.path)).collect();
    ExposedFiles {
        origin: origin.to_owned(),
        missing_page: missing_page.clone(),
        answers: files
            .iter()
            .cloned()
            .chain(own.iter().map(|path| found(path)))
            .collect(),
        own_paths: Some(own),
        folder: Some(Folder::Asked {
            path: format!("/{}/", "f".repeat(64)),
            missing_page,
            answers: files,
        }),
        listings: PagePaths::Asked {
            paths: (0..MAX_LISTING_FOLDERS)
                .map(|index| page_path(format!("/{index}{}/", "l".repeat(MAX_PAGE_PATH_BYTES - 3))))
                .collect(),
            more: true,
        },
        source_maps: PagePaths::Asked {
            paths: (0..MAX_SOURCE_MAPS)
                .map(|index| {
                    page_path(format!(
                        "/{index}{}.js.map",
                        "m".repeat(MAX_PAGE_PATH_BYTES - 9)
                    ))
                })
                .collect(),
            more: true,
        },
    }
}

/// A path taken from the page, found, at the longest the report keeps.
fn page_path(path: String) -> header_audit::exposed_files::PathAnswer {
    use header_audit::exposed_files::{MAX_PAGE_PATH_BYTES, PathAnswer, PathResult};
    assert_eq!(path.len(), MAX_PAGE_PATH_BYTES);
    PathAnswer {
        path,
        status: Some(200),
        result: PathResult::Found {},
    }
}

#[test]
fn cookie_names_are_shown_as_text_in_every_format_and_values_never() {
    let url = Url::parse("https://www.example.test/").unwrap();
    let mut headers = HeaderMap::new();
    for field in [
        "<img src=x>|*_`=private-canary; Secure; HttpOnly; SameSite=Lax",
        "sid=private-canary; Domain=example.test",
    ] {
        headers.append("set-cookie", HeaderValue::from_static(field));
    }
    use header_audit::{
        CookieChannel, CookieEffect, CookieInventory, CookieNote, CookiePath, CookieRecord,
        CookieSameSite, ObservedSettings,
    };
    let mut report = report();
    report.origin = url.origin().ascii_serialization();
    report.findings = evaluate(&url, 200, &headers, false).unwrap();
    let record = |name: &str, domain: Option<&str>, notes: Vec<CookieNote>, status| CookieRecord {
        name: Some(name.into()),
        channel: CookieChannel::Https,
        effect: CookieEffect::Session,
        seconds: None,
        secure: domain.is_none(),
        http_only: domain.is_none(),
        same_site: CookieSameSite::Lax,
        domain: domain.map(Into::into),
        path: CookiePath::Root,
        status,
        notes,
    };
    report.settings = ObservedSettings {
        cookies: Some(CookieInventory {
            observed: 2,
            records: vec![
                record("<img src=x>|*_`", None, vec![], Status::Pass),
                record(
                    "sid",
                    Some("example.test"),
                    vec![
                        CookieNote::NotSecure,
                        CookieNote::ScriptReadable,
                        CookieNote::SharedWithSubdomains,
                    ],
                    Status::Warning,
                ),
            ],
        }),
        ..Default::default()
    };
    let html = String::from_utf8(render_report(&report, ReportFormat::Html, Language::En).unwrap())
        .unwrap();
    assert!(html.contains("<table class=\"overview cookies\">"));
    assert!(html.contains("<code>&lt;img src=x&gt;|*_`</code>"));
    assert!(html.contains("<code>sid</code>"));
    assert!(html.contains(Language::En.text("cookie.sharedWithSubdomains")));
    assert!(!html.contains("<img"));
    let markdown =
        String::from_utf8(render_report(&report, ReportFormat::Markdown, Language::Pl).unwrap())
            .unwrap();
    assert!(markdown.contains(r"\<img src=x\>\|\*\_\`"), "{markdown}");
    assert!(markdown.contains(Language::Pl.text("cookie.sharedWithSubdomains")));
    let mut terminal = Vec::new();
    header_audit::render::terminal::write_scan(
        &mut terminal,
        &scan_of(&report),
        false,
        None,
        None,
        header_audit::render::terminal::Style::new(false),
    )
    .unwrap();
    let terminal = String::from_utf8(terminal).unwrap();
    assert!(terminal.contains("<img src=x>|*_`"));
    for output in [&html, &markdown, &terminal] {
        assert!(!output.contains("private-canary"));
    }
}

#[test]
fn full_policy_inventories_fit_alongside_certificate_names_and_an_opted_in_token() {
    use header_audit::{
        CspHostSource, CspInventory, CspPolicy, ObservedSettings, PolicyList,
        auth::{BearerToken, MAX_TOKEN_BYTES, RequestAuthentication},
        certificate::CertificateSummary,
        evidence::{
            PermissionPolicies, PermissionPolicy, PermissionScope, Permissions,
            additional_permission_features,
        },
    };
    let directives: std::collections::BTreeMap<String, Vec<String>> = [
        "script-src-attr",
        "script-src-elem",
        "style-src-attr",
        "style-src-elem",
    ]
    .map(|name| (name.to_owned(), vec!["value.otherExpressions".to_owned()]))
    .into();
    let list = PolicyList::Policies(
        (0..32)
            .map(|index| {
                let mut directives = directives.clone();
                let mut host_sources = std::collections::BTreeMap::new();
                for (slot, name) in ["script-src-attr", "style-src-elem"]
                    .into_iter()
                    .enumerate()
                {
                    directives.insert(name.to_owned(), vec!["value.cspHosts".to_owned()]);
                    let source = format!("h{index:02}{slot}{}.test", "a".repeat(23));
                    assert_eq!(source.len(), 32);
                    host_sources.insert(
                        name.to_owned(),
                        vec![CspHostSource {
                            source,
                            path_omitted: true,
                        }],
                    );
                }
                CspPolicy {
                    directives,
                    other_directives: false,
                    host_sources,
                    duplicate_directives: Default::default(),
                    trusted_types_policy_names: None,
                }
            })
            .collect(),
    );
    let name = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    let mut r = report();
    r.authentication = RequestAuthentication::Bearer;
    let permission_features = Permissions {
        additional: additional_permission_features()
            .iter()
            .map(|f| (f.name.clone(), PermissionScope::Undeclared))
            .collect(),
        // This fits in a single 4096-byte field and exercises JSON list overhead.
        camera: PermissionScope::Sources {
            includes_self: true,
            origins: (0..275).map(|i| format!("http://h{i}")).collect(),
            unrecognized: true,
        },
        ..Default::default()
    };
    let request_names = || {
        header_audit::CorsTokenList::Names(
            (0..64)
                .map(|i| match i {
                    0 => "*".to_owned(),
                    1 => "authorization".to_owned(),
                    63 => format!("x{i:02}{}", "a".repeat(79)),
                    _ => format!("x{i:02}{}", "a".repeat(29)),
                })
                .collect(),
        )
    };
    let cors_probe = {
        use header_audit::cors_probe::{
            CorsAnswer, CorsProbe, CorsResult, CorsTest, LOOK_ALIKE_SUFFIX, OTHER_SITE,
        };
        let failed = |test, origin: String| CorsAnswer {
            test,
            origin,
            status: None,
            result: CorsResult::Failed {
                key: "error.headersLimit".into(),
            },
        };
        CorsProbe {
            answers: vec![
                failed(CorsTest::OtherSite, OTHER_SITE.into()),
                failed(CorsTest::Null, "null".into()),
                failed(
                    CorsTest::Prefix,
                    format!("https://{name}{LOOK_ALIKE_SUFFIX}"),
                ),
                failed(CorsTest::Http, format!("http://{name}:65535")),
            ],
        }
    };
    r.settings = ObservedSettings {
        cors_probe: Some(cors_probe),
        cors_max_age: Some(header_audit::CorsMaxAge::Seconds(u64::MAX.to_string())),
        cors_requests: Some(header_audit::CorsRequestLists {
            methods: request_names(),
            headers: request_names(),
        }),
        cors_exposure: Some(header_audit::CorsExposure::Names(
            (0..64)
                .map(|i| format!("x{i:02}{}", "a".repeat(29)))
                .collect(),
        )),
        permission_policies: Some(PermissionPolicies {
            enforced: PermissionPolicy::Parsed(permission_features.clone()),
            report_only: PermissionPolicy::Parsed(permission_features),
        }),
        csp: Some(CspInventory {
            enforced: Some(list.clone()),
            report_only: Some(list),
        }),
        certificate: Some(CertificateSummary {
            issued_utc: "2029-10-01T00:00:00Z".into(),
            expires_utc: "2030-01-01T00:00:00Z".into(),
            issuer_common_name: Some("E".repeat(128)),
            san_counts: None,
            san_names: vec![name; 32],
        }),
        cookies: Some(largest_cookie_inventory()),
        disclosure: Some(largest_disclosure_inventory()),
        cache: Some(largest_cache_policy()),
        exposed_files: Some(largest_exposed_files(&r.origin)),
        isolation: Some(header_audit::IsolationPolicies {
            opener: header_audit::IsolationDeclaration::Value(
                header_audit::IsolationValue::SameOriginAllowPopups,
            ),
            opener_report_only: header_audit::IsolationDeclaration::Value(
                header_audit::IsolationValue::SameOriginAllowPopups,
            ),
            embedder: header_audit::IsolationDeclaration::Value(
                header_audit::IsolationValue::Credentialless,
            ),
            embedder_report_only: header_audit::IsolationDeclaration::Value(
                header_audit::IsolationValue::Credentialless,
            ),
            resource: header_audit::IsolationDeclaration::Value(
                header_audit::IsolationValue::CrossOrigin,
            ),
            secure_context: false,
        }),
        legacy: Some(header_audit::LegacyHeaders {
            headers: header_audit::LegacyHeader::ALL.to_vec(),
            xss_protection: Some(header_audit::XssProtection {
                modes: serde_json::from_value(serde_json::json!([
                    "block",
                    "filter",
                    "off",
                    "unreadable"
                ]))
                .unwrap(),
                repeated: true,
            }),
        }),
        ..Default::default()
    };
    let token = BearerToken::new("x".repeat(MAX_TOKEN_BYTES)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    for format in [ReportFormat::Json, ReportFormat::Markdown] {
        let path = directory.path().join(format.extension());
        save_report_with_token(&r, format, Language::Pl, &path, &token).unwrap();
        if matches!(format, ReportFormat::Markdown) {
            let bytes = fs::read(&path).unwrap();
            assert!((65_537..=262_144).contains(&bytes.len()));
            let text = String::from_utf8(bytes).unwrap().replace('\\', "");
            assert!(text.contains("h310"));
            assert!(text.contains("h311"));
            assert!(text.contains(Language::Pl.text("csp.sourceScope")));
            assert!(text.contains(Language::Pl.text("cors.requestMethodsWildcardNote")));
            assert!(text.contains(Language::Pl.text("cors.requestHeadersWildcardNote")));
            assert!(text.contains(&"x".repeat(MAX_TOKEN_BYTES)));
        }
        if matches!(format, ReportFormat::Json) {
            let bytes = fs::read(&path).unwrap();
            assert!(bytes.len() <= header_audit::import::MAX_REPORT_BYTES);
            // The largest audit with its token still keeps the readable layout.
            assert!(bytes.iter().filter(|b| **b == b'\n').count() > 1);
            // An indented form over the limit is written again without indentation.
            let indented = render_report(&r, ReportFormat::Json, Language::En)
                .unwrap()
                .len();
            let mut padded = r.clone();
            // The origin appears twice, in the address and in the report.
            padded.origin.push_str(
                &"a".repeat((header_audit::import::MAX_REPORT_BYTES - indented + 1000) / 2),
            );
            let compact = render_report(&padded, ReportFormat::Json, Language::En).unwrap();
            assert!(compact.len() <= header_audit::import::MAX_REPORT_BYTES);
            assert_eq!(compact.iter().filter(|b| **b == b'\n').count(), 1);
            let reopened = load_report(&path).unwrap();
            assert_eq!(reopened.settings.cookies, r.settings.cookies);
            assert_eq!(reopened.settings.disclosure, r.settings.disclosure);
            assert_eq!(reopened.settings.cache, r.settings.cache);
            assert_eq!(reopened.settings.legacy, r.settings.legacy);
            assert_eq!(reopened.settings.isolation, r.settings.isolation);
            assert_eq!(reopened.settings.exposed_files, r.settings.exposed_files);
            assert_eq!(reopened.settings.cors_requests, r.settings.cors_requests);
            assert_eq!(reopened.settings.cors_exposure, r.settings.cors_exposure);
            assert_eq!(reopened.settings.cors_probe, r.settings.cors_probe);
            assert_eq!(
                reopened.settings.permission_policies,
                r.settings.permission_policies
            );
            assert_eq!(
                reopened.settings.display_rows("csp", Language::Pl).len(),
                580
            );
        }
    }
    // Keep the category budget at 128 per mode while exercising 64 mixed lists per mode
    // alongside the same certificate, permission inventories and opted-in token.
    let inventory = r.settings.csp.as_mut().unwrap();
    for list in [&mut inventory.enforced, &mut inventory.report_only] {
        let Some(PolicyList::Policies(policies)) = list else {
            panic!("missing fixture policies")
        };
        for policy in policies {
            policy
                .directives
                .retain(|name, _| policy.host_sources.contains_key(name));
            for values in policy.directives.values_mut() {
                values.push("value.cspNone".to_owned());
            }
        }
    }
    for format in [ReportFormat::Json, ReportFormat::Markdown] {
        let path = directory
            .path()
            .join(format!("mixed-none.{}", format.extension()));
        save_report_with_token(&r, format, Language::Pl, &path, &token).unwrap();
        if matches!(format, ReportFormat::Json) {
            let reopened = load_report(&path).unwrap();
            let rows = reopened.settings.display_rows("csp", Language::Pl);
            assert_eq!(
                rows.iter()
                    .filter(|(_, value)| value.contains(Language::Pl.text("csp.noneMixed")))
                    .count(),
                128
            );
        } else {
            let text = fs::read_to_string(path).unwrap().replace('\\', "");
            assert_eq!(
                text.matches(Language::Pl.text("csp.noneMixed")).count(),
                128
            );
        }
    }
    // Exercise the full category budget with inline, strict-dynamic and attribute notes.
    let policy = CspPolicy {
        directives: [(
            "default-src".to_owned(),
            [
                "value.cspUnsafeHashes",
                "value.cspInline",
                "value.cspHash",
                "value.cspStrictDynamic",
            ]
            .map(str::to_owned)
            .to_vec(),
        )]
        .into(),
        ..Default::default()
    };
    let list = PolicyList::Policies(vec![policy; 32]);
    r.settings.csp = Some(CspInventory {
        enforced: Some(list.clone()),
        report_only: Some(list),
    });
    for language in [Language::En, Language::Pl] {
        for format in [ReportFormat::Json, ReportFormat::Markdown] {
            let path = directory.path().join(format!(
                "inline-{}.{}",
                language.text("csp.inline.scripts"),
                format.extension()
            ));
            save_report_with_token(&r, format, language, &path, &token).unwrap();
            let bytes = fs::read(path).unwrap();
            let text = if matches!(format, ReportFormat::Json) {
                parse_report(&bytes)
                    .unwrap()
                    .settings
                    .display_rows("csp", language)
                    .into_iter()
                    .map(|(_, v)| v)
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                String::from_utf8(bytes.to_vec()).unwrap().replace('\\', "")
            };
            for key in [
                "csp.inlineAttributes",
                "csp.strictDynamicScripts",
                "csp.strictDynamicTrust",
                "csp.strictDynamicHandlers",
            ] {
                assert_eq!(text.matches(language.text(key)).count(), 64);
            }
            assert!(!text.contains(language.text("csp.strictDynamicNoSeed")));
            let prefix = language
                .text("csp.inlineOverride")
                .split("{contexts}")
                .next()
                .unwrap();
            assert_eq!(text.matches(prefix).count(), 64);
            let attribute_note = language.text("csp.unsafeHashesAttributes").replace(
                "{contexts}",
                &format!(
                    "{}, {}",
                    language.text("csp.context.handlers"),
                    language.text("csp.context.styleAttributes")
                ),
            );
            assert_eq!(text.matches(&attribute_note).count(), 64);
            assert!(!text.contains(language.text("csp.unsafeHashesNoHash")));
        }
    }
    // Keep all 128 categories per mode while combining the compilation notes
    // with attribute hashes and strict-dynamic, including their missing-hash notes.
    let policy = CspPolicy {
        directives: [(
            "default-src".to_owned(),
            [
                "value.cspEval",
                "value.cspWasmEval",
                "value.cspUnsafeHashes",
                "value.cspStrictDynamic",
            ]
            .map(str::to_owned)
            .to_vec(),
        )]
        .into(),
        ..Default::default()
    };
    let list = PolicyList::Policies(vec![policy; 32]);
    r.settings.csp = Some(CspInventory {
        enforced: Some(list.clone()),
        report_only: Some(list),
    });
    for language in [Language::En, Language::Pl] {
        for format in [ReportFormat::Json, ReportFormat::Markdown] {
            let path = directory.path().join(format!(
                "compilation-{}.{}",
                language.text("csp.inline.scripts"),
                format.extension()
            ));
            save_report_with_token(&r, format, language, &path, &token).unwrap();
            let bytes = fs::read(path).unwrap();
            let text = if matches!(format, ReportFormat::Json) {
                parse_report(&bytes)
                    .unwrap()
                    .settings
                    .display_rows("csp", language)
                    .into_iter()
                    .map(|(_, v)| v)
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                String::from_utf8(bytes).unwrap().replace('\\', "")
            };
            for key in [
                "csp.evalBroad",
                "csp.evalWasmRedundant",
                "csp.evalScope",
                "csp.unsafeHashesNoHash",
                "csp.strictDynamicNoSeed",
            ] {
                assert_eq!(text.matches(language.text(key)).count(), 64);
            }
        }
    }
    // Fill the category budget with sandbox and upgrades alongside the same
    // certificate, permissions and token. No details may disappear on export.
    let policy = CspPolicy {
        directives: [
            (
                "sandbox".to_owned(),
                [
                    "value.sandboxScripts",
                    "value.sandboxSameOrigin",
                    "value.sandboxEscape",
                ]
                .map(str::to_owned)
                .to_vec(),
            ),
            (
                "upgrade-insecure-requests".to_owned(),
                vec!["value.cspUpgradeArguments".to_owned()],
            ),
        ]
        .into(),
        ..Default::default()
    };
    let list = PolicyList::Policies(vec![policy; 32]);
    r.settings.csp = Some(CspInventory {
        enforced: Some(list.clone()),
        report_only: Some(list),
    });
    for language in [Language::En, Language::Pl] {
        for format in [ReportFormat::Json, ReportFormat::Markdown] {
            let path = directory.path().join(format!(
                "sandbox-{}.{}",
                language.text("csp.inline.scripts"),
                format.extension()
            ));
            save_report_with_token(&r, format, language, &path, &token).unwrap();
            let bytes = fs::read(path).unwrap();
            let text = if matches!(format, ReportFormat::Json) {
                parse_report(&bytes)
                    .unwrap()
                    .settings
                    .display_rows("csp", language)
                    .into_iter()
                    .map(|(_, value)| value)
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                String::from_utf8(bytes).unwrap().replace('\\', "")
            };
            for key in [
                "csp.sandboxScriptsException",
                "csp.sandboxScriptsOrigin",
                "csp.sandboxTokenEscape",
                "csp.sandboxIgnored",
                "csp.upgradeReview",
                "csp.upgradeIgnored",
            ] {
                assert_eq!(text.matches(language.text(key)).count(), 32);
            }
            for key in ["csp.upgradeArguments", "csp.upgradeScope"] {
                assert_eq!(text.matches(language.text(key)).count(), 64);
            }
        }
    }
    // Exercise the same full report with two Trusted Types categories per policy.
    let policy = CspPolicy {
        directives: [
            (
                "require-trusted-types-for".to_owned(),
                vec![
                    "value.cspTrustedTypesScript".to_owned(),
                    "value.cspTrustedTypesOther".to_owned(),
                ],
            ),
            (
                "upgrade-insecure-requests".to_owned(),
                vec!["value.cspUpgrade".to_owned()],
            ),
            (
                "sandbox".to_owned(),
                vec!["value.sandboxAllRestrictions".to_owned()],
            ),
        ]
        .into(),
        ..Default::default()
    };
    let creation = CspPolicy {
        directives: [(
            "trusted-types".to_owned(),
            [
                "value.cspPolicyNone",
                "value.cspPolicyWildcard",
                "value.cspPolicyDuplicates",
                "value.cspPolicyNames",
            ]
            .map(str::to_owned)
            .to_vec(),
        )]
        .into(),
        trusted_types_policy_names: Some(vec!["a".repeat(32), "B".repeat(32)]),
        ..Default::default()
    };
    for (scenario, policy, expected) in [
        (
            "requirements",
            policy,
            vec![
                ("csp.trustedTypesRequired", 32),
                ("csp.trustedTypesReported", 32),
                ("csp.trustedTypesOther", 64),
                ("csp.trustedTypesInput", 64),
                ("csp.trustedTypesScope", 64),
            ],
        ),
        (
            "creation",
            creation,
            vec![
                ("csp.policyAnyName", 64),
                ("csp.policyDuplicates", 64),
                ("csp.policyReportOnly", 32),
                ("csp.policyDefault", 64),
                ("csp.policyNoneMixed", 64),
                ("csp.policyScope", 64),
            ],
        ),
    ] {
        let list = PolicyList::Policies(vec![policy; 32]);
        r.settings.csp = Some(CspInventory {
            enforced: Some(list.clone()),
            report_only: Some(list),
        });
        for language in [Language::En, Language::Pl] {
            for format in [ReportFormat::Json, ReportFormat::Markdown] {
                let path = directory.path().join(format!(
                    "trusted-types-{scenario}-{}.{}",
                    language.text("csp.inline.scripts"),
                    format.extension()
                ));
                save_report_with_token(&r, format, language, &path, &token).unwrap();
                let bytes = fs::read(path).unwrap();
                eprintln!(
                    "Trusted Types {scenario} full report: {language:?}, {format:?}, {} bytes",
                    bytes.len()
                );
                let text = if matches!(format, ReportFormat::Json) {
                    parse_report(&bytes)
                        .unwrap()
                        .settings
                        .display_rows("csp", language)
                        .into_iter()
                        .map(|(_, value)| value)
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    String::from_utf8(bytes).unwrap().replace('\\', "")
                };
                for (key, count) in &expected {
                    assert_eq!(text.matches(language.text(key)).count(), *count);
                }
                if scenario == "creation" {
                    for name in ["a".repeat(32), "B".repeat(32)] {
                        assert_eq!(
                            text.matches(&language.text("csp.policyName").replace("{name}", &name))
                                .count(),
                            64
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn bearer_file_opt_in_is_per_export_and_import_never_restores_credentials() {
    use header_audit::auth::{BearerToken, RequestAuthentication};
    let temp = tempfile::tempdir().unwrap();
    let token = BearerToken::new("test-export.fixture_token".into()).unwrap();
    let mut r = report();
    let path = temp.path().join("opt-in.json");
    assert!(save_report_with_token(&r, ReportFormat::Json, Language::En, &path, &token).is_err());
    assert!(!path.exists());
    r.authentication = RequestAuthentication::Bearer;
    r.settings = header_audit::ObservedSettings {
        cors_origin: Some("https://client.test".into()),
        ..Default::default()
    };
    save_report_with_token(&r, ReportFormat::Json, Language::En, &path, &token).unwrap();
    let bytes = fs::read(&path).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["bearerToken"], "test-export.fixture_token");
    let reopened = parse_report(&bytes).unwrap();
    assert_eq!(
        reopened.settings.cors_origin.as_deref(),
        Some("https://client.test")
    );
    let md = temp.path().join("opt-in.md");
    save_report_with_token(&r, ReportFormat::Markdown, Language::Pl, &md, &token).unwrap();
    assert!(
        fs::read_to_string(&md)
            .unwrap()
            .contains("`test-export.fixture_token`")
    );
    let page = temp.path().join("opt-in.html");
    save_report_with_token(&r, ReportFormat::Html, Language::En, &page, &token).unwrap();
    assert!(
        fs::read_to_string(&page)
            .unwrap()
            .contains("<pre>test-export.fixture_token</pre>")
    );
    for report in [&r, &reopened] {
        for format in [
            ReportFormat::Json,
            ReportFormat::Markdown,
            ReportFormat::Html,
        ] {
            let normal =
                String::from_utf8(render_report(report, format, Language::En).unwrap()).unwrap();
            assert!(!normal.contains("test-export.fixture_token"));
            assert!(!normal.contains("bearerToken"));
        }
    }
    assert_eq!(
        save_report_with_token(&r, ReportFormat::Json, Language::En, &path, &token),
        Err(ExportError::Exists)
    );
}

#[test]
fn markdown_retains_all_findings_uncertainty_scope_and_privacy_in_both_languages() {
    let mut report = report();
    report.http_status = 302;
    report.redirect_stopped = true;
    report.findings = evaluate(
        &Url::parse(&report.origin).unwrap(),
        302,
        &HeaderMap::new(),
        true,
    )
    .unwrap();
    let mut failed = report.clone();
    failed.http_status = 500;
    failed.redirect_stopped = false;
    for language in [Language::En, Language::Pl] {
        let bytes = render_report(&report, ReportFormat::Markdown, language).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        // The checks in groups, then the technical details.
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("## "))
                .collect::<Vec<_>>(),
            [
                format!("## {}", language.text("checks.title")),
                format!("## {}", language.text("finding.technical")),
            ]
        );
        // HSTS and the twelve page checks, from CSP to violation reporting, are
        // worth a look.
        let review = format!(
            "### {} {} (13)",
            header_audit::render::status_mark(Status::Review).text,
            language.text("status.review")
        );
        assert!(text.lines().any(|l| l == review), "{review}");
        // Each check that asks for action has a section of its own, the others a line.
        let asking: Vec<_> = report
            .findings
            .iter()
            .filter(|f| matches!(f.status, Status::Warning | Status::Review))
            .collect();
        assert_eq!(
            text.lines().filter(|l| l.starts_with("#### ")).count(),
            asking.len()
        );
        // A stopped redirect explains the response; a failed status without one does.
        let failure =
            String::from_utf8(render_report(&failed, ReportFormat::Markdown, language).unwrap())
                .unwrap();
        let words = |s: &str| {
            s.split(|ch: char| !ch.is_alphanumeric())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert!(words(&failure).contains(&words(language.text("app.statusNotice"))));
        // A scope note stays even when a check found nothing to list.
        let html = String::from_utf8(render_report(&report, ReportFormat::Html, language).unwrap())
            .unwrap();
        for key in ["disclosure.scope", "cookie.scope"] {
            assert!(words(&text).contains(&words(language.text(key))), "{key}");
            assert!(words(&html).contains(&words(language.text(key))), "{key}");
        }
        for key in [
            "app.redirectNotice",
            "app.scope",
            "report.privacy",
            "finding.nextStep",
        ]
        .into_iter()
        .chain(
            report
                .findings
                .iter()
                .flat_map(|f| [f.title_key, f.detail_key]),
        )
        .chain(asking.iter().map(|f| f.guidance_key))
        {
            // Compare words without punctuation, since Markdown safely escapes punctuation.
            let words = |s: &str| {
                s.split(|ch: char| !ch.is_alphanumeric())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            assert!(
                words(&text).contains(&words(language.text(key))),
                "missing {key}"
            );
        }
        for secret in ["private-canary", "private-path", "set-cookie", "token="] {
            assert!(!text.contains(secret));
        }
    }
}

#[test]
fn markdown_treats_embedded_markup_as_text_and_rejects_oversized_output() {
    let mut report = report();
    report.origin = "<script>bad</script>\n![x](https://example.test/image)&`".into();
    let text =
        String::from_utf8(render_report(&report, ReportFormat::Markdown, Language::En).unwrap())
            .unwrap();
    assert!(!text.contains("<script>"));
    assert!(!text.contains("![x]("));
    assert!(text.contains(r"\<script\>"));
    let page = String::from_utf8(render_report(&report, ReportFormat::Html, Language::En).unwrap())
        .unwrap();
    assert!(!page.contains("<script>"));
    assert!(page.contains("&lt;script&gt;bad&lt;/script&gt;"));
    for (format, limit) in [
        (ReportFormat::Json, 524_288),
        (ReportFormat::Markdown, 524_288),
        (ReportFormat::Html, 1_048_576),
    ] {
        report.origin = "a".repeat(limit + 1);
        assert_eq!(
            render_report(&report, format, Language::En),
            Err(ExportError::Render)
        );
    }
}

#[test]
fn oversized_token_exports_publish_nothing_for_either_format() {
    use header_audit::auth::{BearerToken, RequestAuthentication};
    let directory = tempfile::tempdir().unwrap();
    let mut r = report();
    r.authentication = RequestAuthentication::Bearer;
    let token = BearerToken::new("fixture_token".into()).unwrap();
    for (format, limit) in [
        (ReportFormat::Json, 524_288),
        (ReportFormat::Markdown, 524_288),
        (ReportFormat::Html, 1_048_576),
    ] {
        r.origin = "a".repeat(limit);
        let path = directory.path().join(format.extension());
        assert_eq!(
            save_report_with_token(&r, format, Language::En, &path, &token),
            Err(ExportError::Render)
        );
        assert!(!path.exists());
    }
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
}

#[test]
fn saving_creates_a_complete_new_utf8_file_without_replacing_existing_targets() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory
        .path()
        .join("report-\u{17c}\u{f3}\u{142}\u{107}.md");
    let report = report();
    save_report(&report, ReportFormat::Markdown, Language::Pl, &target).unwrap();
    assert_eq!(
        fs::read(&target).unwrap(),
        render_report(&report, ReportFormat::Markdown, Language::Pl).unwrap()
    );
    for contents in [b"original contents".as_slice(), b""] {
        fs::write(&target, contents).unwrap();
        assert_eq!(
            save_report(&report, ReportFormat::Json, Language::En, &target),
            Err(ExportError::Exists)
        );
        assert_eq!(fs::read(&target).unwrap(), contents);
    }
    assert_eq!(
        save_report(&report, ReportFormat::Json, Language::En, directory.path()),
        Err(ExportError::Exists)
    );
    assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    assert!(report.findings.iter().any(|f| f.status == Status::Warning));
}

#[test]
fn missing_parent_and_render_failure_do_not_create_a_report() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("missing").join("report.json");
    assert_eq!(
        save_report(&report(), ReportFormat::Json, Language::En, &target),
        Err(ExportError::Write)
    );
    assert!(!target.exists());
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    let mut report = report();
    report.origin = "a".repeat(header_audit::import::MAX_IMPORT_BYTES + 1);
    assert_eq!(
        save_report(
            &report,
            ReportFormat::Json,
            Language::En,
            &directory.path().join("report.json")
        ),
        Err(ExportError::Render)
    );
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn a_dangling_symlink_is_not_replaced_or_followed() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("report.json");
    let destination = directory.path().join("private-file");
    symlink(&destination, &target).unwrap();
    assert_eq!(
        save_report(&report(), ReportFormat::Json, Language::En, &target),
        Err(ExportError::Exists)
    );
    assert!(target.symlink_metadata().unwrap().is_symlink());
    assert!(!destination.exists());
}

#[cfg(windows)]
#[test]
fn windows_alternate_data_streams_are_not_report_targets() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("existing.txt");
    fs::write(&target, b"original").unwrap();
    assert_eq!(
        save_report(
            &report(),
            ReportFormat::Json,
            Language::En,
            &directory.path().join("existing.txt:report")
        ),
        Err(ExportError::InvalidPath)
    );
    assert_eq!(fs::read(target).unwrap(), b"original");
}
