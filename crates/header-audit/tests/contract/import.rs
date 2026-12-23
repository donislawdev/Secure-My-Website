use super::support::*;

use header_audit::{
    Report,
    auth::RequestAuthentication,
    export::ReportFormat,
    import::{ImportError, MAX_IMPORT_BYTES, MAX_REPORT_BYTES, load_scan, parse_scan},
    scan::MAX_SCAN_ADDRESSES,
    text::Language,
};
use reqwest::{Url, header::HeaderMap};
use serde_json::{Value, json};

fn report() -> Report {
    let url = Url::parse("https://example.test").unwrap();
    Report {
        settings: Default::default(),
        http_version: None,
        http3_probe: header_audit::protocol::Http3Probe::NotTested,
        authentication: RequestAuthentication::None,
        origin: url.origin().ascii_serialization(),
        http_status: 200,
        redirects_followed: 0,
        redirect_stopped: false,
        header_count: 0,
        elapsed_ms: 0,
        findings: header_audit::evaluate(&url, 200, &HeaderMap::new(), false).unwrap(),
    }
}

fn value() -> Value {
    serde_json::to_value(report()).unwrap()
}

fn parse(value: &Value) -> Result<Report, ImportError> {
    parse_report_value(value)
}

/// A parsed permission policy lists every feature of the catalog.
fn parsed_features(camera: Value, microphone: Value, geolocation: Value) -> Value {
    let additional: serde_json::Map<String, Value> =
        header_audit::evidence::additional_permission_features()
            .iter()
            .map(|feature| (feature.name.clone(), json!("undeclared")))
            .collect();
    json!({"camera":camera, "microphone":microphone, "geolocation":geolocation, "additional":additional})
}

#[test]
fn content_type_import_accepts_only_bounded_canonical_media_types() {
    let mut sample = value();
    sample["settings"] = json!({"facts":[]});
    assert!(parse(&sample).unwrap().settings.content_type.is_none());
    for name in [
        "text/html",
        "application/vnd.example+json",
        "x/$&",
        &format!("a/{}", "b".repeat(253)),
    ] {
        sample["settings"]["contentType"] = json!({"mediaType":name});
        let report = parse(&sample).unwrap();
        for language in [Language::En, Language::Pl] {
            assert!(
                report
                    .settings
                    .display_rows("nosniff", language)
                    .contains(&(language.text("contentType.label").into(), name.into()))
            );
        }
    }
    for name in [
        "Text/html",
        "text/html; note=secret",
        "text/* ",
        "a/b\n",
        "a/b/c",
        "report",
        &format!("a/{}", "b".repeat(254)),
    ] {
        sample["settings"]["contentType"] = json!({"mediaType":name});
        assert!(parse(&sample).is_err(), "{name:?}");
    }
}

#[test]
fn csp_duplicate_counts_validate_presence_types_and_shared_directive_budget() {
    let policy = json!({"directives":{"script-src":["value.cspSelf"]},"otherDirectives":false,"hostSources":{}});
    let wrap = |policies: Value| {
        let mut r = value();
        r["settings"] = json!({"facts":[],"csp":{"enforced":{"policies":policies}}});
        r
    };
    let cases: Value =
        serde_json::from_str(include_str!("../fixtures/csp-duplicate-counts.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let mut p = policy.clone();
        if let Some(counts) = case.get("counts") {
            p["duplicateDirectives"] = counts.clone();
        }
        let input = wrap(json!([p.clone()]));
        let parsed = parse(&input);
        assert_eq!(
            parsed.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
        if let Ok(report) = parsed {
            assert_eq!(
                serde_json::to_value(&report).unwrap()["settings"]["csp"]["enforced"]["policies"]
                    [0],
                p
            );
            for language in [Language::En, Language::Pl] {
                let rows = report.settings.display_rows("csp", language);
                let counts = &p["duplicateDirectives"];
                let expected = if counts.as_object().unwrap().is_empty() {
                    language.text("csp.duplicatesNone").to_owned()
                } else {
                    language
                        .text("csp.duplicateCount")
                        .replace("{name}", "script-src")
                        .replace("{count}", &counts["script-src"].to_string())
                };
                assert!(rows.iter().any(|(_, v)| *v == expected));
                let markdown = String::from_utf8(
                    render_report(&report, ReportFormat::Markdown, language).unwrap(),
                )
                .unwrap()
                .replace('\\', "");
                assert!(markdown.contains(&expected));
            }
        }
    }
    let mut full = policy.clone();
    full["duplicateDirectives"] = json!({"script-src":127});
    assert!(parse(&wrap(json!([full.clone(), policy.clone()]))).is_err());
    full["otherDirectives"] = true.into();
    assert!(parse(&wrap(json!([full.clone()]))).is_err());
    full["otherDirectives"] = false.into();
    let mut both = wrap(json!([full.clone()]));
    both["settings"]["csp"]["reportOnly"] = json!({"policies":[full]});
    assert!(parse(&both).is_ok());
}

#[test]
fn csp_hosts_validate_projection_consistency_and_limits() {
    let wrap = |policy: Value| {
        let mut r = value();
        r["settings"] = json!({"facts":[], "csp":{"enforced":{"policies":[policy]}}});
        r
    };
    let policy = |sources: Value| {
        json!({
            "directives":{"img-src":["value.cspHosts"]}, "otherDirectives":false,
            "hostSources":{"img-src":sources}, "duplicateDirectives":{}
        })
    };
    let host = |source: &str| json!({"source":source,"pathOmitted":false});
    let cases: Value =
        serde_json::from_str(include_str!("../fixtures/csp-host-sources.json")).unwrap();
    for case in cases.as_array().unwrap() {
        if let Some(source) = case["source"].as_str() {
            let p = policy(json!([{"source":source,"pathOmitted":case["pathOmitted"]}]));
            let r = parse(&wrap(p.clone())).unwrap();
            assert_eq!(
                serde_json::to_value(r).unwrap()["settings"]["csp"]["enforced"]["policies"][0],
                p
            );
        } else {
            assert_eq!(
                parse(&wrap(policy(json!([host(
                    case["input"].as_str().unwrap()
                )]))))
                .unwrap_err(),
                ImportError::Invalid
            );
        }
    }
    for sources in [
        json!([]),
        json!([host("https://UPPER.test")]),
        json!([host("https://host.test/path")]),
        json!([host("host.test"), host("host.test")]),
        json!([{"source":"host.test"}]),
        json!([{"source":"host.test","pathOmitted":"false"}]),
    ] {
        assert_eq!(
            parse(&wrap(policy(sources))).unwrap_err(),
            ImportError::Invalid
        );
    }
    let base = policy(json!([host("host.test")]));
    for bad in [
        json!({"directives":{"img-src":["value.cspHosts"]},"hostSources":{}}),
        json!({"directives":{"img-src":["value.cspSelf"]},"hostSources":{"img-src":[host("host.test")]}}),
        json!({"directives":{"img-src":["value.cspSelf"]},"hostSources":null}),
        json!({"directives":{"img-src":["value.cspSelf"]}}),
        json!({"directives":{"img-src":["value.cspHosts"]},"hostSources":{"report-uri":[host("host.test")]}}),
    ] {
        let mut bad = bad;
        bad["otherDirectives"] = false.into();
        bad["duplicateDirectives"] = json!({});
        assert_eq!(parse(&wrap(bad)).unwrap_err(), ImportError::Invalid);
    }
    let none_recognized = json!({"directives":{"img-src":["value.otherExpressions"]},
        "otherDirectives":false,"hostSources":{},"duplicateDirectives":{}});
    assert!(parse(&wrap(none_recognized)).is_ok());
    for (count, accepted) in [(64, true), (65, false)] {
        let sources: Vec<_> = (0..count).map(|i| host(&format!("h{i}.test"))).collect();
        assert_eq!(parse(&wrap(policy(json!(sources)))).is_ok(), accepted);
    }
    for (size, accepted) in [(2048, true), (2049, false)] {
        assert_eq!(
            parse(&wrap(policy(json!([host(&"a".repeat(size))])))).is_ok(),
            accepted
        );
    }
    let mut both = wrap(base.clone());
    let full = policy(json!([host(&"a".repeat(2048))]));
    both["settings"]["csp"]["enforced"]["policies"] = json!([full.clone(), base]);
    assert!(parse(&both).is_err());
    both["settings"]["csp"]["enforced"]["policies"] = json!([full.clone()]);
    both["settings"]["csp"]["reportOnly"] = json!({"policies":[full]});
    assert!(parse(&both).is_ok());
}

#[test]
fn stored_settings_reject_unknown_keys_controls_and_unbounded_values() {
    let mut r = value();
    r["settings"] = json!({"facts":[],"corsOrigin":"https://client.test"});
    assert!(parse(&r).is_ok());
    for changes in [
        json!({"facts":[{"labelKey":"fact.permissions.camera","valueKey":"private-canary"}]}),
        json!({"corsOrigin":"https://user:secret@client.test"}),
        json!({"corsOrigin":"https://client.test/?secret"}),
        json!({"hsts":{"maxAgeSeconds":"18446744073709551616","includeSubdomains":true}}),
        json!({"certificate":{"chainIncomplete":false,"issuedUtc":"2039-10-01T00:00:00Z","expiresUtc":"private-canary","sanNames":[]}}),
        json!({"certificate":{"chainIncomplete":false,"issuedUtc":"private-canary","expiresUtc":"2040-01-01T00:00:00Z","sanNames":[]}}),
        json!({"certificate":{"chainIncomplete":false,"issuedUtc":"2039-02-29T00:00:00Z","expiresUtc":"2040-01-01T00:00:00Z","sanNames":[]}}),
        json!({"certificate":{"chainIncomplete":false,"expiresUtc":"2040-01-01T00:00:00Z","sanNames":[]}}),
        json!({"certificate":{"chainIncomplete":false,"issuedUtc":"2039-10-01T00:00:00Z","expiresUtc":"2040-01-01T00:00:00Z","sanNames":[],"issuerCommonName":"bad\ntext"}}),
        json!({"certificate":{"chainIncomplete":false,"issuedUtc":"2039-10-01T00:00:00Z","expiresUtc":"2040-01-01T00:00:00Z","sanNames":["x.test/path"]}}),
        json!({"certificate":{"chainIncomplete":false,"issuedUtc":"2039-10-01T00:00:00Z","expiresUtc":"2040-01-01T00:00:00Z","sanNames":[],"issuerOrganization":"bad\ntext"}}),
        json!({"certificate":{"issuedUtc":"2039-10-01T00:00:00Z","expiresUtc":"2040-01-01T00:00:00Z","sanNames":[]}}),
        json!({"redirectTo":"https://client.test/?secret"}),
        json!({"redirectTo":"/start"}),
        json!({"certificate":{"chainIncomplete":false,"issuedUtc":"2039-10-01T00:00:00Z","expiresUtc":"2040-01-01T00:00:00Z","issuerCommonName":null,"sanCounts":null}}),
    ] {
        let mut input = r.clone();
        input["settings"]
            .as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        assert_eq!(parse(&input).unwrap_err(), ImportError::Invalid);
    }
}

#[test]
fn permission_sources_reject_impossible_lists_and_permission_facts() {
    let mut input = value();
    let camera = json!({"sources":{"includesSelf":true,"unrecognized":true,"origins":[]}});
    input["settings"] = json!({"facts":[], "permissionPolicies": {
        "enforced": {"parsed": parsed_features(camera, json!("anyOrigin"), json!("selfOnly"))},
        "reportOnly": "missing"
    }});
    assert!(parse(&input).is_ok());
    let sources = "/settings/permissionPolicies/enforced/parsed/camera/sources";
    for origins in [
        vec!["https://*.127.0.0.1".to_owned()],
        vec!["https://example.test/".to_owned()],
        vec!["https://example.test".to_owned(); 2],
        (0..400)
            .map(|i| format!("https://host{i}.example"))
            .collect(),
    ] {
        let mut invalid = input.clone();
        invalid.pointer_mut(sources).unwrap()["origins"] = json!(origins);
        assert_eq!(parse(&invalid).unwrap_err(), ImportError::Invalid);
    }
    let mut invalid = input.clone();
    invalid.pointer_mut(sources).unwrap()["unrecognized"] = false.into();
    assert_eq!(parse(&invalid).unwrap_err(), ImportError::Invalid);
    // Permissions have a structured field and are never stored as facts.
    input["settings"]["facts"] =
        json!([{"labelKey":"fact.permissions.camera","valueKey":"value.anyOrigin"}]);
    assert_eq!(parse(&input).unwrap_err(), ImportError::Invalid);
}

#[test]
fn additional_permission_settings_cover_the_catalog_and_share_the_origin_budget() {
    let mut input = value();
    let mut features = parsed_features(json!("undeclared"), json!("empty"), json!("selfOnly"));
    features["additional"]["usb"] = json!("empty");
    features["additional"]["clipboard-read"] = json!("anyOrigin");
    input["settings"] = json!({"facts":[], "permissionPolicies": {
        "enforced":{"parsed":features}, "reportOnly":"missing"
    }});
    let report = parse(&input).unwrap();
    let exported = render_report(&report, ReportFormat::Json, Language::En).unwrap();
    let roundtrip = report_json(&exported);
    assert_eq!(
        roundtrip["settings"]["permissionPolicies"],
        input["settings"]["permissionPolicies"]
    );
    let additional = "/settings/permissionPolicies/enforced/parsed/additional";
    for (name, invalid) in [
        ("unknown-private-canary", json!("empty")),
        ("camera", json!("empty")),
        ("USB", json!("empty")),
        ("usb", json!("private-canary")),
        (
            "usb",
            json!({"sources":{"includesSelf":false,"unrecognized":false,"origins":["https://x.test/?secret"]}}),
        ),
    ] {
        let mut broken = input.clone();
        broken.pointer_mut(additional).unwrap()[name] = invalid;
        assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid, "{name}");
    }
    for invalid in [json!(null), json!([]), json!({})] {
        let mut broken = input.clone();
        *broken.pointer_mut(additional).unwrap() = invalid;
        assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid);
    }
    let mut short = input.clone();
    short
        .pointer_mut(additional)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("usb");
    assert_eq!(parse(&short).unwrap_err(), ImportError::Invalid);
    let sources = json!({"sources":{"includesSelf":false,"unrecognized":false,
        "origins":(0..100).map(|i|format!("https://long-host-{i}.example")).collect::<Vec<_>>()}});
    input.pointer_mut(additional).unwrap()["usb"] = sources.clone();
    assert!(parse(&input).is_ok());
    input["settings"]["permissionPolicies"]["enforced"]["parsed"]["camera"] = sources;
    assert_eq!(parse(&input).unwrap_err(), ImportError::Invalid);
}

#[test]
fn permission_policy_modes_validate_independently() {
    let features = parsed_features(json!("empty"), json!("selfOnly"), json!("undeclared"));
    let mut input = value();
    input["settings"] = json!({"facts":[], "permissionPolicies": {
        "enforced":"missing", "reportOnly":{"parsed":features}
    }});
    assert!(parse(&input).is_ok());
    for mode in ["enforced", "reportOnly"] {
        for state in [
            json!("missing"),
            json!("invalid"),
            json!("limited"),
            json!({"parsed":features}),
        ] {
            input["settings"]["permissionPolicies"][mode] = state;
            let report = parse(&input).unwrap();
            let rendered = render_report(&report, ReportFormat::Json, Language::En).unwrap();
            assert_eq!(
                parse_report(&rendered)
                    .unwrap()
                    .settings
                    .permission_policies,
                report.settings.permission_policies
            );
        }
        let mut credentials = features.clone();
        credentials["camera"] = json!({"sources":{"includesSelf":false,"unrecognized":false,"origins":["https://user:secret@host.test"]}});
        for invalid in [
            json!("private-canary"),
            json!(null),
            json!({"parsed":{}}),
            json!({"parsed":credentials}),
        ] {
            let mut broken = input.clone();
            broken["settings"]["permissionPolicies"][mode] = invalid;
            assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid);
        }
    }
}

#[test]
fn exported_reports_open_without_reassessing_or_reordering_findings() {
    let expected = value();
    let bytes = render_report(&report(), ReportFormat::Json, Language::En).unwrap();
    assert_eq!(
        serde_json::to_value(parse_report(&bytes).unwrap()).unwrap(),
        expected
    );
    let mut extended = expected.clone();
    extended["unrecognized"] = json!({"token": "private-canary", "script": "<script>"});
    extended["findings"][0]["unrecognized"] = json!("private-canary");
    extended["findings"].as_array_mut().unwrap().reverse();
    let parsed = parse(&extended).unwrap();
    // Reversed: the last check of the audit order comes first.
    assert_eq!(
        parsed.findings[0].id,
        header_audit::check_ids()[header_audit::check_ids().len() - 1]
    );
    assert!(
        !serde_json::to_string(&parsed)
            .unwrap()
            .contains("private-canary")
    );
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(&bytes);
    assert!(parse_report(&bom).is_ok());
}

#[test]
fn only_supported_complete_reports_and_unique_known_findings_are_accepted() {
    for (field, invalid) in [
        ("authentication", json!("cookie")),
        ("httpStatus", json!(99)),
        ("httpStatus", json!(600)),
        ("httpStatus", json!(200.5)),
        ("httpVersion", json!("HTTP/999")),
        ("http3Probe", json!("unsupported")),
        ("redirectsFollowed", json!(6)),
        ("headerCount", json!(129)),
        ("headerCount", json!(-1)),
        ("elapsedMs", json!(0.5)),
        ("elapsedMs", json!(9_007_199_254_740_992_u64)),
        ("redirectStopped", json!(0)),
        ("findings", json!([])),
    ] {
        let mut input = value();
        input[field] = invalid;
        assert_eq!(parse(&input).unwrap_err(), ImportError::Invalid, "{field}");
    }
    for field in value().as_object().unwrap().keys() {
        let mut input = value();
        input.as_object_mut().unwrap().remove(field);
        assert_eq!(
            parse(&input).unwrap_err(),
            ImportError::Invalid,
            "missing {field}"
        );
    }
    let mut duplicate = value();
    duplicate["findings"][1] = duplicate["findings"][0].clone();
    assert_eq!(parse(&duplicate).unwrap_err(), ImportError::Invalid);
    for (field, invalid) in [
        ("id", "unknown"),
        ("titleKey", "check.cors"),
        ("titleKey", "error.response"),
        ("detailKey", "__proto__"),
        ("detailKey", "detail.unknown"),
        ("detailKey", "check.https"),
        ("guidanceKey", "guidance.unknown"),
        ("guidanceKey", "error.response"),
        ("status", "success"),
    ] {
        let mut input = value();
        input["findings"][0][field] = json!(invalid);
        assert_eq!(parse(&input).unwrap_err(), ImportError::Invalid, "{field}");
    }
}

#[test]
fn reports_need_every_check_exactly_once() {
    let mut missing = value();
    missing["findings"]
        .as_array_mut()
        .unwrap()
        .retain(|f| f["id"] != "cookies");
    assert_eq!(parse(&missing).unwrap_err(), ImportError::Invalid);
    for replaced in [0, 7] {
        let mut wrong = value();
        wrong["findings"][replaced] = wrong["findings"][8].clone();
        assert_eq!(parse(&wrong).unwrap_err(), ImportError::Invalid);
    }
    let mut long = value();
    let extra = long["findings"][0].clone();
    long["findings"].as_array_mut().unwrap().push(extra);
    assert_eq!(parse(&long).unwrap_err(), ImportError::Invalid);
}

#[test]
fn cookie_inventories_open_only_in_shapes_an_audit_produces() {
    let record = json!({
        "name": "__Host-sid", "channel": "https", "effect": "persistent", "seconds": 600,
        "secure": true, "httpOnly": true, "sameSite": "lax", "domain": null,
        "path": "root", "status": "pass", "notes": []
    });
    let mut input = value();
    input["settings"] = json!({"facts": [], "cookies": {"observed": 2, "records": [record]}});
    let report = parse(&input).unwrap();
    let cookies = report.settings.cookies.as_ref().unwrap();
    assert_eq!(cookies.records[0].name.as_deref(), Some("__Host-sid"));
    let rows = report.settings.display_rows("cookies", Language::Pl);
    assert_eq!(rows[1].1, "1");
    for (field, invalid) in [
        ("name", json!("a\u{1b}[2J")),
        ("name", json!("x".repeat(65))),
        ("channel", json!("ftp")),
        ("effect", json!("session")),
        ("seconds", json!(34_560_001)),
        ("seconds", json!(-1)),
        ("sameSite", json!("strict ")),
        ("domain", json!("EXAMPLE.test")),
        ("domain", json!("example.test/private")),
        ("path", json!("/private")),
        ("status", json!("notApplicable")),
        ("notes", json!(["unknownNote"])),
        ("notes", json!(["rejectedDomain"])),
        ("notes", json!(["notSecure", "notSecure"])),
        ("secure", json!("true")),
    ] {
        let mut broken = input.clone();
        broken["settings"]["cookies"]["records"][0][field] = invalid;
        assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid, "{field}");
    }
    for observed in [json!(0), json!(770), json!(-1), json!(1.5)] {
        let mut broken = input.clone();
        broken["settings"]["cookies"]["observed"] = observed;
        assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid);
    }
    let mut missing = input.clone();
    missing["settings"]["cookies"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("httpOnly");
    assert_eq!(parse(&missing).unwrap_err(), ImportError::Invalid);
}

#[test]
fn cache_policies_open_only_in_shapes_an_audit_produces() {
    // The desktop validator reads the same file.
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/cache-policies.json")).unwrap();
    assert!(cases.iter().filter(|c| c["valid"] == false).count() >= 32);
    for case in &cases {
        let mut input = value();
        input["settings"] = json!({"facts": [], "cache": case["policy"]});
        assert_eq!(
            parse(&input).is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    let mut input = value();
    input["settings"] = json!({"facts": [], "cache": cases[0]["policy"]});
    let report = parse(&input).unwrap();
    for language in [Language::En, Language::Pl] {
        let rows = report.settings.display_rows("cache", language);
        // Browser, shared caches, the cookie, directives and one row per note.
        assert_eq!(rows.len(), 14);
        assert!(rows[0].1.contains("18446744073709551615"));
        assert_eq!(rows[2].0, language.text("cache.sharedCookie"));
        assert!(rows[2].1.contains("18446744073709551615"));
        assert!(rows[3].1.contains("65535"));
    }
    // Reports without the policy still open, with nothing to show.
    input["settings"] = json!({"facts": []});
    let report = parse(&input).unwrap();
    assert!(
        report
            .settings
            .display_rows("cache", Language::En)
            .is_empty()
    );
}

#[test]
fn outdated_headers_open_only_in_shapes_an_audit_produces() {
    // The rule tests and the desktop validator read the same file.
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/legacy-headers.json")).unwrap();
    for case in &cases {
        let mut input = value();
        input["settings"] = json!({"facts": [], "legacy": case["legacy"]});
        assert_eq!(
            parse(&input).is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    let mut input = value();
    input["settings"] = json!({"facts": [], "legacy": cases[0]["legacy"]});
    let report = parse(&input).unwrap();
    for language in [Language::En, Language::Pl] {
        let rows = report.settings.display_rows("legacy", language);
        let names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            header_audit::LegacyHeader::ALL.map(header_audit::LegacyHeader::name)
        );
        // Four settings, the repeat note and the browsers that dropped it.
        assert_eq!(rows[0].1.lines().count(), 6);
    }
    // A report without outdated headers opens with nothing to show.
    input["settings"] = json!({"facts": [], "legacy": null});
    assert!(
        parse(&input)
            .unwrap()
            .settings
            .display_rows("legacy", Language::En)
            .is_empty()
    );
}

#[test]
fn isolation_policies_open_only_in_shapes_an_audit_produces() {
    // The rule tests and the desktop validator read the same file.
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/isolation-policies.json")).unwrap();
    for case in &cases {
        let mut input = value();
        input["settings"] = json!({"facts": [], "isolation": case["isolation"]});
        assert_eq!(
            parse(&input).is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    let mut input = value();
    input["settings"] = json!({"facts": [], "isolation": cases[0]["isolation"]});
    let report = parse(&input).unwrap();
    for language in [Language::En, Language::Pl] {
        let rows = report.settings.display_rows("isolation", language);
        let names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            header_audit::IsolationHeader::ALL.map(header_audit::IsolationHeader::name)
        );
        // Without HTTPS the opener policy is ignored, and the row says so.
        assert_eq!(rows[0].1.lines().count(), 2);
    }
    // A report without the policies opens with nothing to show.
    input["settings"] = json!({"facts": [], "isolation": null});
    assert!(
        parse(&input)
            .unwrap()
            .settings
            .display_rows("isolation", Language::En)
            .is_empty()
    );
}

#[test]
fn checks_of_the_domain_open_only_in_shapes_an_audit_produces() {
    // The window reads the same file, and shows the same rows.
    let cases: Value =
        serde_json::from_str(include_str!("../fixtures/domain-checks.json")).unwrap();
    for (setting, check) in [
        ("mtaSts", "mtasts"),
        ("dnssec", "dnssec"),
        ("ipv6", "ipv6"),
        ("oldTls", "https"),
    ] {
        for case in cases[setting].as_array().unwrap() {
            let name = format!("{setting}: {}", case["name"]);
            let mut input = value();
            input["settings"] = json!({ "facts": [], setting: case["value"] });
            let Some(expected) = case["rows"].as_array() else {
                assert!(parse(&input).is_err(), "{name}");
                continue;
            };
            let settings = parse(&input).expect(&name).settings;
            let expected: Vec<_> = expected
                .iter()
                .map(|row| (row[0].as_str().unwrap(), row[1].as_str().unwrap()))
                .collect();
            let shown = settings.display_rows(check, Language::En);
            let shown: Vec<_> = shown
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let wanted: Vec<_> = expected
                .iter()
                .map(|(key, text)| (Language::En.text(key), *text))
                .collect();
            assert_eq!(shown, wanted, "{name}");
            let polish = settings.display_rows(check, Language::Pl);
            assert_eq!(polish.len(), expected.len(), "{name}");
            assert!(polish.iter().all(|(_, text)| !text.contains('{')), "{name}");
        }
    }
}

#[test]
fn disclosure_inventories_open_only_in_shapes_an_audit_produces() {
    let mut input = value();
    input["settings"] = json!({"facts": [], "disclosure": {"observed": 3, "records": [
        {"header": "Server", "value": "nginx/1.24.0", "reveals": "version", "finalResponse": true},
        {"header": "X-Kong-Request-Id", "value": null, "reveals": "component", "finalResponse": false}
    ]}});
    let report = parse(&input).unwrap();
    let rows = report.settings.display_rows("disclosure", Language::Pl);
    let t = |key| Language::Pl.text(key);
    assert_eq!(rows[0], (t("disclosure.fields").to_owned(), "3".to_owned()));
    assert_eq!(
        rows[1],
        (t("disclosure.omitted").to_owned(), "1".to_owned())
    );
    assert_eq!(
        rows[3].1,
        [
            t("disclosure.valueNotKept"),
            t("disclosure.component"),
            t("disclosure.redirectOnly")
        ]
        .join("\n")
    );
    // The desktop app checks the same cases in disclosure.test.ts.
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/disclosure-inventories.json")).unwrap();
    assert!(cases.iter().filter(|c| c["valid"] == false).count() >= 30);
    for case in &cases {
        let mut input = value();
        input["settings"] = json!({"facts": [], "disclosure": case["inventory"]});
        assert_eq!(
            parse(&input).is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn origins_cannot_smuggle_paths_credentials_or_terminal_controls() {
    let mut probe = value();
    probe["origin"] = json!("http://example.test");
    probe["http3Probe"] = json!("confirmed");
    assert_eq!(parse(&probe).unwrap_err(), ImportError::Invalid);
    probe["origin"] = json!("https://example.test");
    assert!(parse(&probe).is_ok());
    probe["http3Probe"] = json!("requiresHttps");
    assert_eq!(parse(&probe).unwrap_err(), ImportError::Invalid);
    for origin in [
        "https://example.test/",
        "https://example.test/private-canary",
        "https://user:private-canary@example.test",
        "https://example.test?private-canary",
        "https://example.test#private-canary",
        "file:///private-canary",
        "null",
        "https://example.test\n",
        "https://example.test\u{1b}[2J",
        "https://EXAMPLE.test",
        "https://example.test:443",
        " https://example.test",
    ] {
        let mut input = value();
        input["origin"] = json!(origin);
        assert_eq!(
            parse(&input).unwrap_err(),
            ImportError::Invalid,
            "{origin:?}"
        );
    }
    for origin in [
        "http://127.0.0.1:8080",
        "https://[::1]:8443",
        "https://xn--bcher-kva.test",
    ] {
        let mut input = value();
        input["origin"] = json!(origin);
        assert!(parse(&input).is_ok());
    }
    let mut bearer = value();
    bearer["authentication"] = json!("bearer");
    assert!(parse(&bearer).is_ok());
    bearer["redirectsFollowed"] = json!(1);
    assert_eq!(parse(&bearer).unwrap_err(), ImportError::Invalid);
    bearer["redirectsFollowed"] = json!(0);
    bearer["origin"] = json!("http://example.test");
    assert_eq!(parse(&bearer).unwrap_err(), ImportError::Invalid);
}

#[test]
fn file_byte_limit_includes_whitespace_and_rejects_non_files() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.json");
    // One address keeps the budget of one report.
    let mut bytes = serde_json::to_vec(&scan_value(&value())).unwrap();
    bytes.resize(MAX_REPORT_BYTES, b' ');
    assert!(parse_report(&bytes).is_ok());
    std::fs::write(&path, &bytes).unwrap();
    assert!(load_report(&path).is_ok());
    bytes.push(b' ');
    assert_eq!(parse_report(&bytes).unwrap_err(), ImportError::TooLarge);
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(load_report(&path).unwrap_err(), ImportError::TooLarge);
    // Each address adds one budget, up to the most addresses a scan can have.
    let mut two = scan_value(&value());
    let mut second = two["entries"][0].clone();
    second["address"] = json!("https://example.test/second");
    two["entries"].as_array_mut().unwrap().push(second);
    let mut bytes = serde_json::to_vec(&two).unwrap();
    bytes.resize(2 * MAX_REPORT_BYTES, b' ');
    assert_eq!(parse_scan(&bytes).unwrap().entries.len(), 2);
    bytes.push(b' ');
    assert_eq!(parse_scan(&bytes).unwrap_err(), ImportError::TooLarge);
    assert_eq!(MAX_IMPORT_BYTES, MAX_SCAN_ADDRESSES * MAX_REPORT_BYTES);
    let huge = vec![b' '; MAX_IMPORT_BYTES + 1];
    assert_eq!(parse_scan(&huge).unwrap_err(), ImportError::TooLarge);
    let huge_path = directory.path().join("huge.json");
    std::fs::write(&huge_path, &huge).unwrap();
    assert_eq!(load_scan(&huge_path).unwrap_err(), ImportError::TooLarge);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        load_report(directory.path()).unwrap_err(),
        ImportError::Read
    );
    assert_eq!(
        load_report(&directory.path().join("missing")).unwrap_err(),
        ImportError::Read
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
fn malformed_or_ambiguous_json_is_rejected_without_raw_error_details() {
    let text = serde_json::to_string(&scan_value(&value())).unwrap();
    for input in [
        String::new(),
        " ".into(),
        "null".into(),
        format!("{text}{text}"),
        text.replacen('{', "{\"schemaVersion\":3,", 1),
        text.replacen("\"origin\":", "\"origin\":null,\"origin\":", 1),
        text.replacen("\"origin\":", "\"origin\":[[[[[", 1),
    ] {
        let error = parse_report(input.as_bytes()).unwrap_err();
        assert_eq!(error, ImportError::Invalid);
        assert_eq!(error.key(), "error.importInvalid");
    }
    // What Windows PowerShell 5.1 leaves after `--json > report.json`.
    let mut utf16 = vec![0xff, 0xfe];
    utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let error = parse_report(&utf16).unwrap_err();
    assert_eq!(error, ImportError::Utf16);
    assert_eq!(error.key(), "error.importUtf16");
    let mut bad_utf8 = text.into_bytes();
    bad_utf8.pop();
    bad_utf8.extend_from_slice(b",\"unknown\":\"\xff\"}");
    assert_eq!(parse_report(&bad_utf8).unwrap_err(), ImportError::Invalid);
    let mut nested = value();
    nested["unknown"] = json!("private-canary");
    let text = serde_json::to_string(&scan_value(&nested))
        .unwrap()
        .replace(
            "\"private-canary\"",
            &format!("{}0{}", "[".repeat(200), "]".repeat(200)),
        );
    // Unknown metadata is not materialized into a recursive Value tree.
    assert!(parse_report(text.as_bytes()).is_ok());
}

#[test]
fn a_saved_scan_names_canonical_unique_addresses_that_match_their_reports() {
    // The desktop validator reads the same cases.
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/scan-shapes.json")).unwrap();
    assert!(cases.iter().filter(|case| case["valid"] == false).count() >= 25);
    let base = value();
    let build = |case: &Value| {
        let entries: Vec<Value> = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|spec| {
                let mut entry = json!({"address": spec["address"]});
                if let Some(origin) = spec.get("origin") {
                    let mut report = base.clone();
                    report["origin"] = origin.clone();
                    report["authentication"] = spec
                        .get("authentication")
                        .unwrap_or(&case["authentication"])
                        .clone();
                    entry["report"] = report;
                }
                if let Some(failure) = spec.get("failure") {
                    entry["failure"] = failure.clone();
                }
                entry
            })
            .collect();
        json!({"schemaVersion": 3, "authentication": case["authentication"], "entries": entries})
    };
    let open = |value: &Value| parse_scan(&serde_json::to_vec(value).unwrap());
    for case in &cases {
        let scan = build(case);
        assert_eq!(
            open(&scan).is_ok(),
            case["valid"] == true,
            "{}",
            case["name"]
        );
    }
    let good = build(&cases[0]);
    for (field, invalid) in [
        ("schemaVersion", json!(1)),
        ("schemaVersion", json!(4)),
        ("schemaVersion", json!("3")),
        ("authentication", json!("cookie")),
        ("entries", json!({})),
    ] {
        let mut input = good.clone();
        input[field] = invalid;
        assert_eq!(open(&input).unwrap_err(), ImportError::Invalid, "{field}");
    }
    for field in ["schemaVersion", "authentication", "entries"] {
        let mut input = good.clone();
        input.as_object_mut().unwrap().remove(field);
        assert_eq!(open(&input).unwrap_err(), ImportError::Invalid, "{field}");
    }
    let mut long = good.clone();
    long["entries"][0]["address"] = json!(format!("https://example.test/{}", "a".repeat(4096)));
    assert_eq!(open(&long).unwrap_err(), ImportError::Invalid);
    let failed = open(&build(&cases[5])).unwrap();
    assert_eq!(failed.failures(), 1);
    assert_eq!(failed.entries[0].failure().unwrap().key, "error.timeout");
    // At most as many addresses as one scan can check.
    let entry = |n: usize| {
        let mut entry = good["entries"][0].clone();
        entry["address"] = json!(format!("https://example.test/{n}"));
        entry
    };
    let mut full = good.clone();
    full["entries"] = (0..MAX_SCAN_ADDRESSES).map(entry).collect();
    assert_eq!(open(&full).unwrap().entries.len(), MAX_SCAN_ADDRESSES);
    full["entries"]
        .as_array_mut()
        .unwrap()
        .push(entry(MAX_SCAN_ADDRESSES));
    assert_eq!(open(&full).unwrap_err(), ImportError::Invalid);
}
