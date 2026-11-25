use header_audit::{
    Report,
    auth::RequestAuthentication,
    export::{ReportFormat, render_report},
    import::{ImportError, MAX_IMPORT_BYTES, load_report, parse_report},
    text::Language,
};
use reqwest::{Url, header::HeaderMap};
use serde_json::{Value, json};

fn report() -> Report {
    let url = Url::parse("https://example.test").unwrap();
    Report {
        schema_version: 3,
        settings: None,
        http_version: None,
        http3_probe: None,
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
    parse_report(&serde_json::to_vec(value).unwrap())
}

#[test]
fn content_type_import_accepts_only_bounded_canonical_media_types() {
    let mut sample = value();
    sample["settings"] = json!({"facts":[]});
    assert!(
        parse(&sample)
            .unwrap()
            .settings
            .unwrap()
            .content_type
            .is_none()
    );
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
                    .as_ref()
                    .unwrap()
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
    let policy = json!({"directives":{"script-src":["value.cspSelf"]},"otherDirectives":false});
    let wrap = |policies: Value| {
        let mut r = value();
        r["settings"] = json!({"facts":[],"csp":{"enforced":{"policies":policies}}});
        r
    };
    let cases: Value =
        serde_json::from_str(include_str!("fixtures/csp-duplicate-counts.json")).unwrap();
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
                let rows = report
                    .settings
                    .as_ref()
                    .unwrap()
                    .display_rows("csp", language);
                let expected = match p.get("duplicateDirectives") {
                    None => language.text("csp.duplicatesUnrecorded").to_owned(),
                    Some(counts) if counts.as_object().unwrap().is_empty() => {
                        language.text("csp.duplicatesNone").to_owned()
                    }
                    Some(counts) => language
                        .text("csp.duplicateCount")
                        .replace("{name}", "script-src")
                        .replace("{count}", &counts["script-src"].to_string()),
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
fn csp_hosts_validate_projection_consistency_and_limits_without_changing_older_reports() {
    let wrap = |policy: Value| {
        let mut r = value();
        r["settings"] = json!({"facts":[], "csp":{"enforced":{"policies":[policy]}}});
        r
    };
    let policy = |sources: Value| {
        json!({
            "directives":{"img-src":["value.cspHosts"]}, "otherDirectives":false,
            "hostSources":{"img-src":sources}
        })
    };
    let host = |source: &str| json!({"source":source,"pathOmitted":false});
    let cases: Value =
        serde_json::from_str(include_str!("fixtures/csp-host-sources.json")).unwrap();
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
        json!({"directives":{"img-src":["value.cspHosts"]},"otherDirectives":false}),
        json!({"directives":{"img-src":["value.cspSelf"]},"hostSources":{"img-src":[host("host.test")]},"otherDirectives":false}),
        json!({"directives":{"img-src":["value.cspSelf"]},"hostSources":null,"otherDirectives":false}),
        json!({"directives":{"img-src":["value.cspHosts"]},"hostSources":{"report-uri":[host("host.test")]},"otherDirectives":false}),
    ] {
        assert_eq!(parse(&wrap(bad)).unwrap_err(), ImportError::Invalid);
    }
    let legacy =
        json!({"directives":{"img-src":["value.otherExpressions"]},"otherDirectives":false});
    assert!(parse(&wrap(legacy.clone())).is_ok());
    let mut checked_empty = legacy;
    checked_empty["hostSources"] = json!({});
    assert!(parse(&wrap(checked_empty)).is_ok());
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
        json!({"certificate":{"expiresUtc":"private-canary","sanNames":[]}}),
        json!({"certificate":{"expiresUtc":"2040-01-01T00:00:00Z","issuerCommonName":"bad\ntext"}}),
        json!({"certificate":{"expiresUtc":"2040-01-01T00:00:00Z","sanNames":["x.test/path"]}}),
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
fn permission_sources_reject_impossible_lists_and_conflicting_legacy_facts() {
    let mut input = value();
    input["settings"] = json!({"facts":[], "permissions": {
        "camera":{"sources":{"includesSelf":true,"unrecognized":true,"origins":[]}},
        "microphone":"anyOrigin", "geolocation":"selfOnly"
    }});
    assert!(parse(&input).is_ok());
    for origins in [
        vec!["https://*.127.0.0.1".to_owned()],
        vec!["https://example.test/".to_owned()],
        vec!["https://example.test".to_owned(); 2],
        (0..400)
            .map(|i| format!("https://host{i}.example"))
            .collect(),
    ] {
        let mut invalid = input.clone();
        invalid["settings"]["permissions"]["camera"]["sources"]["origins"] = json!(origins);
        assert_eq!(parse(&invalid).unwrap_err(), ImportError::Invalid);
    }
    let mut invalid = input.clone();
    invalid["settings"]["permissions"]["camera"]["sources"]["unrecognized"] = false.into();
    assert_eq!(parse(&invalid).unwrap_err(), ImportError::Invalid);
    input["settings"]["facts"] =
        json!([{"labelKey":"fact.permissions.camera","valueKey":"value.anyOrigin"}]);
    assert_eq!(parse(&input).unwrap_err(), ImportError::Invalid);
}

#[test]
fn additional_permission_settings_preserve_coverage_and_share_the_origin_budget() {
    let mut input = value();
    input["settings"] = json!({"facts":[], "permissionPolicies": {
        "enforced":{"parsed":{"camera":"undeclared", "microphone":"empty", "geolocation":"selfOnly",
            "additional":{"usb":"empty", "clipboard-read":"anyOrigin"}}},
        "reportOnly":"missing"
    }});
    let report = parse(&input).unwrap();
    let exported = render_report(&report, ReportFormat::Json, Language::En).unwrap();
    let roundtrip: serde_json::Value = serde_json::from_slice(&exported).unwrap();
    assert_eq!(
        roundtrip["settings"]["permissionPolicies"],
        input["settings"]["permissionPolicies"]
    );
    for invalid in [
        json!({"unknown-private-canary":"empty"}),
        json!({"camera":"empty"}),
        json!({"USB":"empty"}),
        json!({"usb":"private-canary"}),
        json!({"usb":{"sources":{"includesSelf":false,"unrecognized":false,"origins":["https://x.test/?secret"]}}}),
        json!(null),
        json!([]),
    ] {
        let mut broken = input.clone();
        broken["settings"]["permissionPolicies"]["enforced"]["parsed"]["additional"] = invalid;
        assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid);
    }
    let sources = json!({"sources":{"includesSelf":false,"unrecognized":false,
        "origins":(0..100).map(|i|format!("https://long-host-{i}.example")).collect::<Vec<_>>()}});
    input["settings"]["permissionPolicies"]["enforced"]["parsed"]["additional"] =
        json!({"usb":sources});
    assert!(parse(&input).is_ok());
    input["settings"]["permissionPolicies"]["enforced"]["parsed"]["camera"] = sources;
    assert_eq!(parse(&input).unwrap_err(), ImportError::Invalid);
}

#[test]
fn permission_policy_modes_validate_independently_and_reject_conflicting_representations() {
    let features = json!({"camera":"empty", "microphone":"selfOnly", "geolocation":"undeclared"});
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
                    .unwrap()
                    .permission_policies,
                report.settings.unwrap().permission_policies
            );
        }
        for invalid in [
            json!("private-canary"),
            json!(null),
            json!({"parsed":{}}),
            json!({"parsed":{"camera":{"sources":{"includesSelf":false,"unrecognized":false,"origins":["https://user:secret@host.test"]}},"microphone":"empty","geolocation":"empty"}}),
        ] {
            let mut broken = input.clone();
            broken["settings"]["permissionPolicies"][mode] = invalid;
            assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid);
        }
    }
    for legacy in [
        json!({"permissions":features}),
        json!({"facts":[{"labelKey":"fact.permissions.camera","valueKey":"value.anyOrigin"}]}),
    ] {
        let mut broken = input.clone();
        broken["settings"]
            .as_object_mut()
            .unwrap()
            .extend(legacy.as_object().unwrap().clone());
        assert_eq!(parse(&broken).unwrap_err(), ImportError::Invalid);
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
    assert_eq!(parsed.findings[0].id, "cookies");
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
        ("schemaVersion", json!(1)),
        ("schemaVersion", json!(2)),
        ("schemaVersion", json!(4)),
        ("schemaVersion", json!("3")),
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
fn reports_saved_before_the_cookies_check_open_with_it_marked_as_not_recorded() {
    let mut legacy = value();
    legacy["findings"]
        .as_array_mut()
        .unwrap()
        .retain(|f| f["id"] != "cookies");
    let report = parse(&legacy).unwrap();
    assert_eq!(report.findings.len(), header_audit::CHECK_IDS.len());
    let cookies = report.findings.last().unwrap();
    assert_eq!(
        (
            cookies.id,
            cookies.status,
            cookies.detail_key,
            cookies.guidance_key
        ),
        (
            "cookies",
            header_audit::Status::NotApplicable,
            "detail.cookiesNotRecorded",
            "guidance.cookiesNotRecorded"
        )
    );
    // An older report cannot carry cookies, and a current one needs every check.
    let mut mixed = legacy.clone();
    mixed["settings"] = json!({"facts": [], "cookies": {"observed": 1, "records": []}});
    assert_eq!(parse(&mixed).unwrap_err(), ImportError::Invalid);
    for replaced in [0, 7] {
        let mut wrong = value();
        wrong["findings"][replaced] = wrong["findings"][8].clone();
        wrong["findings"].as_array_mut().unwrap().pop();
        assert_eq!(parse(&wrong).unwrap_err(), ImportError::Invalid);
    }
    let mut short = legacy.clone();
    short["findings"].as_array_mut().unwrap().pop();
    assert_eq!(parse(&short).unwrap_err(), ImportError::Invalid);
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
    let cookies = report.settings.as_ref().unwrap().cookies.as_ref().unwrap();
    assert_eq!(cookies.records[0].name.as_deref(), Some("__Host-sid"));
    let rows = report
        .settings
        .as_ref()
        .unwrap()
        .display_rows("cookies", Language::Pl);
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
    for observed in [json!(0), json!(769), json!(-1), json!(1.5)] {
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
    let mut bytes = serde_json::to_vec(&value()).unwrap();
    bytes.resize(MAX_IMPORT_BYTES, b' ');
    assert!(parse_report(&bytes).is_ok());
    std::fs::write(&path, &bytes).unwrap();
    assert!(load_report(&path).is_ok());
    bytes.push(b' ');
    assert_eq!(parse_report(&bytes).unwrap_err(), ImportError::TooLarge);
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(load_report(&path).unwrap_err(), ImportError::TooLarge);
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
    let text = serde_json::to_string(&value()).unwrap();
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
    let mut bad_utf8 = text.into_bytes();
    bad_utf8.pop();
    bad_utf8.extend_from_slice(b",\"unknown\":\"\xff\"}");
    assert_eq!(parse_report(&bad_utf8).unwrap_err(), ImportError::Invalid);
    let mut nested = value();
    nested["unknown"] = json!("private-canary");
    let text = serde_json::to_string(&nested).unwrap().replace(
        "\"private-canary\"",
        &format!("{}0{}", "[".repeat(200), "]".repeat(200)),
    );
    // Unknown metadata is not materialized into a recursive Value tree.
    assert!(parse_report(text.as_bytes()).is_ok());
}
