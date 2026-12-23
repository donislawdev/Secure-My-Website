mod support;
use support::*;

use header_audit::{
    CspHostSource, CspInventory, CspPolicy, ObservedSettings, PolicyList, Report, Status,
    auth::{BearerToken, MAX_TOKEN_BYTES, RequestAuthentication},
    evaluate,
    export::{ExportError, ReportFormat},
    import::MAX_REPORT_BYTES,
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

/// Two host names in each of 32 policies, beside the categories of two more lists.
fn policies_with_hosts() -> PolicyList {
    let policy = |index: usize| {
        let mut policy = CspPolicy::default();
        for name in ["script-src-elem", "style-src-attr"] {
            let other = vec!["value.otherExpressions".to_owned()];
            policy.directives.insert(name.to_owned(), other);
        }
        for (slot, name) in ["script-src-attr", "style-src-elem"]
            .into_iter()
            .enumerate()
        {
            let source = format!("h{index:02}{slot}{}.test", "a".repeat(23));
            assert_eq!(source.len(), 32);
            let hosts = vec!["value.cspHosts".to_owned()];
            policy.directives.insert(name.to_owned(), hosts);
            policy.host_sources.insert(
                name.to_owned(),
                vec![CspHostSource {
                    source,
                    path_omitted: true,
                }],
            );
        }
        policy
    };
    PolicyList::Policies((0..32).map(policy).collect())
}

/// The same policies enforced and in Report-Only.
fn in_both_modes(list: PolicyList) -> CspInventory {
    CspInventory {
        enforced: Some(list.clone()),
        report_only: Some(list),
    }
}

/// A host name of the greatest length DNS allows.
fn longest_name() -> String {
    ["a", "b", "c", "d"]
        .map(|letter| letter.repeat(if letter == "d" { 61 } else { 63 }))
        .join(".")
}

fn largest_cors_probe() -> header_audit::cors_probe::CorsProbe {
    use header_audit::cors_probe::{
        CorsAnswer, CorsProbe, CorsResult, CorsTest, LOOK_ALIKE_SUFFIX, OTHER_SITE,
        preflight::{ChangeMethod, Preflight, PreflightResult},
    };
    let name = longest_name();
    let answers = [
        (CorsTest::OtherSite, OTHER_SITE.to_owned()),
        (CorsTest::Null, "null".to_owned()),
        (
            CorsTest::Prefix,
            format!("https://{name}{LOOK_ALIKE_SUFFIX}"),
        ),
        (CorsTest::Http, format!("http://{name}:65535")),
    ]
    .map(|(test, origin)| CorsAnswer {
        test,
        origin,
        status: None,
        result: CorsResult::Failed {
            key: "error.headersLimit".into(),
        },
    });
    CorsProbe {
        answers: answers.into(),
        preflight: Some(Preflight {
            status: Some(200),
            result: PreflightResult::Allowed {
                credentials: false,
                json: false,
                methods: vec![ChangeMethod::Put, ChangeMethod::Patch, ChangeMethod::Delete],
            },
        }),
    }
}

fn largest_cors_request_lists() -> header_audit::CorsRequestLists {
    let names = (0..64)
        .map(|i| match i {
            0 => "*".to_owned(),
            1 => "authorization".to_owned(),
            63 => format!("x{i:02}{}", "a".repeat(79)),
            _ => format!("x{i:02}{}", "a".repeat(29)),
        })
        .collect();
    let list = header_audit::CorsTokenList::Names(names);
    header_audit::CorsRequestLists {
        methods: list.clone(),
        headers: list,
    }
}

fn largest_permission_policies() -> header_audit::evidence::PermissionPolicies {
    use header_audit::evidence::{
        PermissionPolicies, PermissionPolicy, PermissionScope, Permissions,
        additional_permission_features,
    };
    let features = Permissions {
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
    PermissionPolicies {
        enforced: PermissionPolicy::Parsed(features.clone()),
        report_only: PermissionPolicy::Parsed(features),
    }
}

fn largest_isolation_policies() -> header_audit::IsolationPolicies {
    use header_audit::{IsolationDeclaration::Value, IsolationPolicies, IsolationValue};
    IsolationPolicies {
        opener: Value(IsolationValue::SameOriginAllowPopups),
        opener_report_only: Value(IsolationValue::SameOriginAllowPopups),
        embedder: Value(IsolationValue::Credentialless),
        embedder_report_only: Value(IsolationValue::Credentialless),
        resource: Value(IsolationValue::CrossOrigin),
        secure_context: false,
    }
}

fn largest_legacy_headers() -> header_audit::LegacyHeaders {
    let modes = serde_json::json!(["block", "filter", "off", "unreadable"]);
    header_audit::LegacyHeaders {
        headers: header_audit::LegacyHeader::ALL.to_vec(),
        xss_protection: Some(header_audit::XssProtection {
            modes: serde_json::from_value(modes).unwrap(),
            repeated: true,
        }),
    }
}

/// A report with every inventory at its largest, sent with a token.
fn fullest_report() -> Report {
    let mut report = report();
    report.authentication = RequestAuthentication::Bearer;
    report.settings = ObservedSettings {
        cors_probe: Some(largest_cors_probe()),
        cors_max_age: Some(header_audit::CorsMaxAge::Seconds(u64::MAX.to_string())),
        cors_requests: Some(largest_cors_request_lists()),
        cors_exposure: Some(header_audit::CorsExposure::Names(
            (0..64)
                .map(|i| format!("x{i:02}{}", "a".repeat(29)))
                .collect(),
        )),
        permission_policies: Some(largest_permission_policies()),
        csp: Some(in_both_modes(policies_with_hosts())),
        certificate: Some(header_audit::certificate::CertificateSummary {
            issued_utc: "2029-10-01T00:00:00Z".into(),
            expires_utc: "2030-01-01T00:00:00Z".into(),
            issuer_common_name: Some("E".repeat(128)),
            issuer_organization: Some("O".repeat(128)),
            chain_incomplete: true,
            san_counts: None,
            san_names: vec![longest_name(); 32],
        }),
        cookies: Some(largest_cookie_inventory()),
        disclosure: Some(largest_disclosure_inventory()),
        cache: Some(largest_cache_policy()),
        exposed_files: Some(largest_exposed_files(&report.origin)),
        isolation: Some(largest_isolation_policies()),
        legacy: Some(largest_legacy_headers()),
        ..Default::default()
    };
    report
}

fn longest_token() -> BearerToken {
    BearerToken::new("x".repeat(MAX_TOKEN_BYTES)).unwrap()
}

/// Saves the report with its token in a new file and returns what it holds.
fn saved_with_token(report: &Report, format: ReportFormat, language: Language) -> Vec<u8> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(format.extension());
    save_report_with_token(report, format, language, &path, &longest_token()).unwrap();
    fs::read(path).unwrap()
}

/// The fullest report with 32 copies of `policy` in each mode, as every language and
/// format shows it after saving: the CSP rows of a reopened JSON, or the Markdown.
fn full_report_texts(policy: CspPolicy) -> Vec<(Language, String)> {
    let mut report = fullest_report();
    report.settings.csp = Some(in_both_modes(PolicyList::Policies(vec![policy; 32])));
    let mut texts = Vec::new();
    for language in [Language::En, Language::Pl] {
        let json = saved_with_token(&report, ReportFormat::Json, language);
        let rows = parse_report(&json)
            .unwrap()
            .settings
            .display_rows("csp", language);
        let values: Vec<_> = rows.into_iter().map(|(_, value)| value).collect();
        texts.push((language, values.join("\n")));
        let markdown = saved_with_token(&report, ReportFormat::Markdown, language);
        let markdown = String::from_utf8(markdown).unwrap().replace('\\', "");
        texts.push((language, markdown));
    }
    texts
}

/// A policy with these directives, each with its source categories.
fn policy_of(directives: &[(&str, &[&str])]) -> CspPolicy {
    CspPolicy {
        directives: directives
            .iter()
            .map(|(name, values)| {
                let values = values.iter().map(|value| (*value).to_owned()).collect();
                ((*name).to_owned(), values)
            })
            .collect(),
        ..Default::default()
    }
}

fn assert_counts(text: &str, language: Language, expected: &[(&str, usize)]) {
    for (key, count) in expected {
        assert_eq!(text.matches(language.text(key)).count(), *count, "{key}");
    }
}

#[test]
fn the_fullest_report_fits_and_reopens_unchanged_with_an_opted_in_token() {
    let report = fullest_report();
    let bytes = saved_with_token(&report, ReportFormat::Json, Language::Pl);
    assert!(bytes.len() <= MAX_REPORT_BYTES);
    // The largest audit with its token still keeps the readable layout.
    assert!(bytes.iter().filter(|b| **b == b'\n').count() > 1);
    let reopened = parse_report(&bytes).unwrap().settings;
    let saved = &report.settings;
    assert_eq!(reopened.cookies, saved.cookies);
    assert_eq!(reopened.disclosure, saved.disclosure);
    assert_eq!(reopened.cache, saved.cache);
    assert_eq!(reopened.legacy, saved.legacy);
    assert_eq!(reopened.isolation, saved.isolation);
    assert_eq!(reopened.exposed_files, saved.exposed_files);
    assert_eq!(reopened.cors_requests, saved.cors_requests);
    assert_eq!(reopened.cors_exposure, saved.cors_exposure);
    assert_eq!(reopened.cors_probe, saved.cors_probe);
    assert_eq!(reopened.permission_policies, saved.permission_policies);
    assert_eq!(reopened.display_rows("csp", Language::Pl).len(), 580);

    // An indented form over the limit is written again without indentation.
    let indented = render_report(&report, ReportFormat::Json, Language::En)
        .unwrap()
        .len();
    let mut padded = report;
    // The origin appears twice, in the address and in the report.
    let padding = "a".repeat((MAX_REPORT_BYTES - indented + 1000) / 2);
    padded.origin.push_str(&padding);
    let compact = render_report(&padded, ReportFormat::Json, Language::En).unwrap();
    assert!(compact.len() <= MAX_REPORT_BYTES);
    assert_eq!(compact.iter().filter(|b| **b == b'\n').count(), 1);
}

#[test]
fn the_fullest_markdown_keeps_every_host_note_and_the_opted_in_token() {
    let language = Language::Pl;
    let bytes = saved_with_token(&fullest_report(), ReportFormat::Markdown, language);
    assert!((65_537..=262_144).contains(&bytes.len()));
    let text = String::from_utf8(bytes).unwrap().replace('\\', "");
    for expected in [
        "h310",
        "h311",
        language.text("csp.sourceScope"),
        language.text("cors.requestMethodsWildcardNote"),
        language.text("cors.requestHeadersWildcardNote"),
        &"x".repeat(MAX_TOKEN_BYTES),
    ] {
        assert!(text.contains(expected), "{expected}");
    }
}

#[test]
fn a_full_report_explains_every_none_beside_other_sources() {
    // Keep the category budget at 128 per mode while exercising 64 mixed lists per mode
    // alongside the same certificate, permission inventories and opted-in token.
    let mut report = fullest_report();
    let mut list = policies_with_hosts();
    let PolicyList::Policies(policies) = &mut list else {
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
    report.settings.csp = Some(in_both_modes(list));
    let language = Language::Pl;
    let note = language.text("csp.noneMixed");
    let json = saved_with_token(&report, ReportFormat::Json, language);
    let rows = parse_report(&json)
        .unwrap()
        .settings
        .display_rows("csp", language);
    let noted = rows.iter().filter(|(_, value)| value.contains(note));
    assert_eq!(noted.count(), 128);
    let markdown = saved_with_token(&report, ReportFormat::Markdown, language);
    let text = String::from_utf8(markdown).unwrap().replace('\\', "");
    assert_eq!(text.matches(note).count(), 128);
}

#[test]
fn a_full_report_keeps_inline_strict_dynamic_and_attribute_notes() {
    let policy = policy_of(&[(
        "default-src",
        &[
            "value.cspUnsafeHashes",
            "value.cspInline",
            "value.cspHash",
            "value.cspStrictDynamic",
        ],
    )]);
    for (language, text) in full_report_texts(policy) {
        assert_counts(
            &text,
            language,
            &[
                ("csp.inlineAttributes", 64),
                ("csp.strictDynamicScripts", 64),
                ("csp.strictDynamicTrust", 64),
                ("csp.strictDynamicHandlers", 64),
                ("csp.strictDynamicNoSeed", 0),
                ("csp.unsafeHashesNoHash", 0),
            ],
        );
        let note = language.text("csp.inlineOverride");
        let prefix = note.split("{contexts}").next().unwrap();
        assert_eq!(text.matches(prefix).count(), 64);
        let contexts = format!(
            "{}, {}",
            language.text("csp.context.handlers"),
            language.text("csp.context.styleAttributes")
        );
        let attribute_note = language
            .text("csp.unsafeHashesAttributes")
            .replace("{contexts}", &contexts);
        assert_eq!(text.matches(&attribute_note).count(), 64);
    }
}

#[test]
fn a_full_report_keeps_compilation_and_missing_hash_notes() {
    // All 128 categories per mode combine the compilation notes with attribute hashes
    // and strict-dynamic, including their missing-hash notes.
    let policy = policy_of(&[(
        "default-src",
        &[
            "value.cspEval",
            "value.cspWasmEval",
            "value.cspUnsafeHashes",
            "value.cspStrictDynamic",
        ],
    )]);
    for (language, text) in full_report_texts(policy) {
        assert_counts(
            &text,
            language,
            &[
                ("csp.evalBroad", 64),
                ("csp.evalWasmRedundant", 64),
                ("csp.evalScope", 64),
                ("csp.unsafeHashesNoHash", 64),
                ("csp.strictDynamicNoSeed", 64),
            ],
        );
    }
}

#[test]
fn a_full_report_keeps_sandbox_and_upgrade_notes() {
    let policy = policy_of(&[
        (
            "sandbox",
            &[
                "value.sandboxScripts",
                "value.sandboxSameOrigin",
                "value.sandboxEscape",
            ],
        ),
        ("upgrade-insecure-requests", &["value.cspUpgradeArguments"]),
    ]);
    for (language, text) in full_report_texts(policy) {
        assert_counts(
            &text,
            language,
            &[
                ("csp.sandboxScriptsException", 32),
                ("csp.sandboxScriptsOrigin", 32),
                ("csp.sandboxTokenEscape", 32),
                ("csp.sandboxIgnored", 32),
                ("csp.upgradeReview", 32),
                ("csp.upgradeIgnored", 32),
                ("csp.upgradeArguments", 64),
                ("csp.upgradeScope", 64),
            ],
        );
    }
}

#[test]
fn a_full_report_keeps_trusted_types_requirements() {
    let policy = policy_of(&[
        (
            "require-trusted-types-for",
            &["value.cspTrustedTypesScript", "value.cspTrustedTypesOther"],
        ),
        ("upgrade-insecure-requests", &["value.cspUpgrade"]),
        ("sandbox", &["value.sandboxAllRestrictions"]),
    ]);
    for (language, text) in full_report_texts(policy) {
        assert_counts(
            &text,
            language,
            &[
                ("csp.trustedTypesRequired", 32),
                ("csp.trustedTypesReported", 32),
                ("csp.trustedTypesOther", 64),
                ("csp.trustedTypesInput", 64),
                ("csp.trustedTypesScope", 64),
            ],
        );
    }
}

#[test]
fn a_full_report_keeps_trusted_types_policy_names() {
    let names = ["a".repeat(32), "B".repeat(32)];
    let mut policy = policy_of(&[(
        "trusted-types",
        &[
            "value.cspPolicyNone",
            "value.cspPolicyWildcard",
            "value.cspPolicyDuplicates",
            "value.cspPolicyNames",
        ],
    )]);
    policy.trusted_types_policy_names = Some(names.to_vec());
    for (language, text) in full_report_texts(policy) {
        assert_counts(
            &text,
            language,
            &[
                ("csp.policyAnyName", 64),
                ("csp.policyDuplicates", 64),
                ("csp.policyReportOnly", 32),
                ("csp.policyDefault", 64),
                ("csp.policyNoneMixed", 64),
                ("csp.policyScope", 64),
            ],
        );
        for name in &names {
            let shown = language.text("csp.policyName").replace("{name}", name);
            assert_eq!(text.matches(&shown).count(), 64);
        }
    }
}

#[test]
fn bearer_file_opt_in_is_per_export_and_import_never_restores_credentials() {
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
        // A stopped redirect explains the response. A failed status without one does.
        let failure =
            String::from_utf8(render_report(&failed, ReportFormat::Markdown, language).unwrap())
                .unwrap();
        let words = |s: &str| {
            s.split(|ch: char| !ch.is_alphanumeric())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let notice = language.text("app.statusNotice").replace("{status}", "500");
        assert!(words(&failure).contains(&words(&notice)));
        // The address is named when the site gave one.
        let mut moved = report.clone();
        let address = "https://other.example/start";
        moved.settings.redirect_to = Some(address.into());
        for (authentication, key) in [
            (RequestAuthentication::None, "app.redirectNotice"),
            (RequestAuthentication::Bearer, "auth.redirectNotice"),
        ] {
            moved.authentication = authentication;
            let notice = language.text(key).replace("{address}", address);
            for format in [ReportFormat::Markdown, ReportFormat::Html] {
                let shown =
                    String::from_utf8(render_report(&moved, format, language).unwrap()).unwrap();
                assert!(words(&shown).contains(&words(&notice)), "{key}");
            }
        }
        // A scope note stays even when a check found nothing to list.
        let html = String::from_utf8(render_report(&report, ReportFormat::Html, language).unwrap())
            .unwrap();
        for key in ["disclosure.scope", "cookie.scope"] {
            assert!(words(&text).contains(&words(language.text(key))), "{key}");
            assert!(words(&html).contains(&words(language.text(key))), "{key}");
        }
        for key in [
            "app.redirectUnknown",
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
