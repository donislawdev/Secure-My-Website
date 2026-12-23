//! The other checks of one response, in every output and in a saved report.

use crate::support::{
    asking_count, asks_for_action, audited_response, complete_with_open_stdin, report_of,
    scan_bytes, serve_in_order,
};
use std::process::Command;

#[test]
fn permission_sources_survive_reopening_and_never_copy_unsupported_entries() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Permissions-Policy: camera=(self \"https://*.Video.Example:443/\" ",
        "\"https://meet.example:8443\" \"https://user:private-canary@invalid.example\"), ",
        "microphone=();report-to=private-canary, usb=(), clipboard-read=*\r\n",
        "Permissions-Policy-Report-Only: camera=(), microphone=*, geolocation=self;report-to=private-canary, usb=self, display-capture=()\r\nContent-Length: 0\r\n\r\n"
    );
    let saved = audited_response(&["--json"], None, response);
    assert_eq!(saved.status.code(), Some(1));
    assert!(
        !std::str::from_utf8(&saved.stdout)
            .unwrap()
            .contains("private-canary")
    );
    let mut input: serde_json::Value = report_of(&saved.stdout);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    std::fs::write(&path, &saved.stdout).unwrap();
    let view = || complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let reopened = view();
    assert_eq!(reopened.status.code(), Some(1));
    let text = String::from_utf8(reopened.stdout).unwrap();
    let expected = "This origin (self), https://*.video.example, https://meet.example:8443, Additional entries could not be interpreted";
    assert!(text.contains(&format!("Camera: {expected}")));
    assert!(text.contains("Enforcing / Microphone: No origins ()"));
    assert!(text.contains("Geolocation: Undeclared"));
    assert!(text.contains("Report-Only (reporting) / Camera: No origins ()"));
    assert!(text.contains("Report-Only (reporting) / Microphone: Any origin (*)"));
    assert!(text.contains("Enforcing / USB devices: No origins ()"));
    assert!(text.contains("Enforcing / Clipboard reading: Any origin (*)"));
    assert!(text.contains("Enforcing / Bluetooth devices: Undeclared"));
    assert!(text.contains("Report-Only (reporting) / USB devices: Same origin (self)"));
    assert!(text.contains("Report-Only (reporting) / Screen capture: No origins ()"));
    assert!(!text.contains("Disabled by this header"));
    let md = audited_response(&["--markdown"], None, response);
    assert_eq!(md.status.code(), Some(1));
    let md = String::from_utf8(md.stdout).unwrap().replace('\\', "");
    assert!(md.contains(&format!("- Enforcing / Camera: `{expected}`\n")));
    assert!(md.contains("- Report-Only (reporting) / Camera: `No origins ()`\n"));
    assert!(md.contains("- Enforcing / USB devices: `No origins ()`\n"));
    assert!(!md.contains("private-canary"));
    input["settings"]["permissionPolicies"]["enforced"]["parsed"]["camera"]["sources"]["origins"]
        [0] = "https://example.test/?private-canary".into();
    std::fs::write(&path, scan_bytes(&input)).unwrap();
    let invalid = view();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(
        !String::from_utf8(invalid.stderr)
            .unwrap()
            .contains("private-canary")
    );
}

#[test]
fn cookies_from_every_response_survive_live_and_offline_reports_without_values() {
    const CHAIN: &[&str] = &[
        "HTTP/1.1 302 Found\r\nLocation: /home\r\nSet-Cookie: hop=private-canary; HttpOnly; SameSite=Lax\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: __Host-sid=private-canary; Secure; Path=/\r\nSet-Cookie: theme=private-canary; Max-Age=0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ];
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("cookies.json");
    let (address, worker) = serve_in_order(CHAIN);
    let output = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args([&address, "--json", "--output", saved.to_str().unwrap()])
        .output()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let bytes = std::fs::read(&saved).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("private-canary"));
    let json: serde_json::Value = report_of(&bytes);
    let finding = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "cookies")
        .unwrap();
    assert_eq!(finding["status"], "warning");
    assert_eq!(finding["detailKey"], "detail.cookiesRejected");
    let cookies = &json["settings"]["cookies"];
    assert_eq!(cookies["observed"], 3);
    let records = cookies["records"].as_array().unwrap();
    let summary: Vec<_> = records
        .iter()
        .map(|r| (r["name"].clone(), r["channel"].clone(), r["effect"].clone()))
        .collect();
    assert_eq!(
        summary,
        [
            ("hop".into(), "http".into(), "session".into()),
            ("__Host-sid".into(), "http".into(), "rejected".into()),
            ("theme".into(), "http".into(), "removal".into()),
        ]
    );
    assert_eq!(records[0]["notes"], serde_json::json!(["setOverHttp"]));
    assert_eq!(
        records[1]["notes"],
        serde_json::json!(["rejectedSecureOverHttp"])
    );
    let ignored = header_audit::text::english("cookie.rejectedSecureOverHttp");
    for arguments in [vec![], vec!["--markdown"]] {
        let (address, worker) = serve_in_order(CHAIN);
        let live = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
            .arg(&address)
            .args(&arguments)
            .output()
            .unwrap();
        worker.join().unwrap();
        let text = String::from_utf8(live.stdout).unwrap();
        assert!(!text.contains("private-canary"));
        let plain = text.replace('\\', "");
        for expected in ["hop", "__Host-sid", "theme", ignored] {
            assert!(plain.contains(expected), "{expected}\n{text}");
        }
    }
    let reopened = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args(["--report", saved.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8(reopened.stdout).unwrap();
    assert!(text.contains(ignored) && text.contains("__Host-sid"));
    assert!(!text.contains("private-canary"));
}

#[test]
fn responses_without_a_document_keep_their_scope_in_saved_and_live_output() {
    let directory = tempfile::tempdir().unwrap();
    for (response, code, status, detail, count) in [
        (
            "HTTP/1.1 204 No Content\r\nContent-Type: text/html\r\n\r\n",
            204,
            "notApplicable",
            "detail.noDocument",
            8,
        ),
        (
            "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n",
            205,
            "notApplicable",
            "detail.noDocument",
            8,
        ),
        (
            "HTTP/1.1 304 Not Modified\r\nContent-Type: text/html\r\nX-Content-Type-Options: nosniff\r\n\r\n",
            304,
            "review",
            "detail.notModified",
            12,
        ),
    ] {
        let path = directory.path().join(format!("report-{code}.json"));
        let live = audited_response(&["--json"], Some(&path), response);
        assert_eq!(live.status.code(), Some(1)); // The loopback fixture uses HTTP.
        assert!(live.stdout.is_empty());
        let bytes = std::fs::read(&path).unwrap();
        let report: serde_json::Value = report_of(&bytes);
        assert_eq!(report["httpStatus"], code);
        assert_eq!(report["redirectsFollowed"], 0);
        assert_eq!(report["redirectStopped"], false);
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), header_audit::check_ids().len());
        assert_eq!(
            findings
                .iter()
                .filter(|f| f["detailKey"] == detail && f["status"] == status)
                .count(),
            count
        );
        let saved = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
            .arg("--report")
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(saved.status.code(), Some(1));
        assert!(saved.stderr.is_empty());
        let text = String::from_utf8(saved.stdout).unwrap();
        assert_eq!(
            text.matches(header_audit::text::english(detail)).count(),
            count
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn cors_details_survive_http_and_all_cli_output_formats() {
    for (response, status, detail, guidance, expected_text) in [
        (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: null\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 0\r\n\r\n",
            "warning",
            "detail.corsNullCredentials",
            "guidance.corsNull",
            "open a sandboxed frame with the null origin",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: https://allowed.example\r\nX-Internal: private-canary\r\nAccess-Control-Allow-Credentials: True\r\nContent-Length: 0\r\n\r\n",
            "review",
            "detail.corsCredentialsInvalid",
            "guidance.corsCredentials",
            "is not exactly true, so browsers treat it as absent",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\n\r\n",
            "review",
            "detail.corsUncertain",
            "guidance.corsInspect",
            "A CORS header is repeated or unreadable",
        ),
    ] {
        // The JSON report comes first, so the other formats can be held to it.
        let mut asking = 0;
        for args in [vec!["--json"], vec![], vec!["--markdown"]] {
            let output = audited_response(&args, None, response);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stderr.is_empty());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(!text.contains("private-canary"));
            if detail == "detail.corsCredentialsInvalid" && !args.contains(&"--markdown") {
                assert!(text.contains("https://allowed.example"));
            }
            assert!(text.contains("/private-path") && !text.contains("token="));
            if args.contains(&"--json") {
                let json: serde_json::Value = report_of(text.as_bytes());
                let findings = json["findings"].as_array().unwrap();
                assert_eq!(findings.len(), header_audit::check_ids().len());
                let finding = findings.iter().find(|f| f["id"] == "cors").unwrap();
                assert_eq!(finding["status"], status);
                assert_eq!(finding["detailKey"], detail);
                assert_eq!(finding["guidanceKey"], guidance);
                asking = asking_count(&json);
            } else {
                assert!(text.contains(expected_text));
                assert_eq!(text.matches("What to do").count(), asking);
            }
        }
    }
}

#[test]
fn cors_exposure_names_and_cautions_survive_live_and_offline_reports() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
        "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n",
        "Access-Control-Allow-Methods: *, PUT, PROPFIND, get\r\nAccess-Control-Allow-Headers: *, Authorization, X-CSRF-Token\r\n",
        "Access-Control-Expose-Headers: ETag, *, Set-Cookie\r\n",
        "Access-Control-Expose-Headers: etag, X-Request-ID\r\n",
        "Access-Control-Max-Age: 9007199254740993\r\n",
        "ETag: secret-response-value\r\nSet-Cookie: session=secret-response-value\r\nContent-Length: 0\r\n\r\n",
    );
    let json = audited_response(&["--json"], None, response);
    assert_eq!(json.status.code(), Some(1));
    let data: serde_json::Value = report_of(&json.stdout);
    assert_eq!(
        data["settings"]["corsMaxAge"],
        serde_json::json!({"seconds":"9007199254740993"})
    );
    assert_eq!(
        data["settings"]["corsExposure"],
        serde_json::json!({"names":["etag","*","set-cookie","x-request-id"]})
    );
    assert_eq!(
        data["settings"]["corsRequests"],
        serde_json::json!({
            "methods":{"names":["*","PUT","PROPFIND","get"]},
            "headers":{"names":["*","authorization","x-csrf-token"]}
        })
    );
    assert_eq!(
        data["findings"][7]["detailKey"],
        "detail.corsWildcardCredentials"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("exposure.json");
    std::fs::write(&path, json.stdout).unwrap();
    let offline = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    assert_eq!(offline.status.code(), Some(1));
    for result in [
        offline,
        audited_response(&[], None, response),
        audited_response(&["--markdown"], None, response),
    ] {
        assert!(result.stderr.is_empty());
        let text = String::from_utf8(result.stdout).unwrap().replace('\\', "");
        assert!(text.contains("etag, *, set-cookie, x-request-id"));
        assert!(text.contains("9007199254740993"));
        assert!(text.contains(header_audit::text::Language::En.text("cors.maxAgeScope")));
        assert!(text.contains("*, PUT, PROPFIND, get"));
        assert!(text.contains("*, authorization, x-csrf-token"));
        assert!(!text.contains("secret-response-value"));
        for key in [
            "cors.exposeWildcardNote",
            "cors.exposeForbiddenNote",
            "cors.exposeScope",
            "cors.requestMethodsWildcardNote",
            "cors.requestHeadersWildcardNote",
            "cors.requestAuthorizationListed",
            "cors.requestScopeNote",
        ] {
            assert!(text.contains(header_audit::text::Language::En.text(key)));
        }
    }
}

#[test]
fn guidance_is_available_in_every_cli_format_without_exposing_response_values() {
    for (response, expected_key, expected_text) in [
        (
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nSet-Cookie: private-canary\r\n\r\n",
            "guidance.csp",
            "Use a Content-Security-Policy that limits scripts",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Private: private-canary\r\n\r\n",
            "guidance.contentType",
            "that matches the content, such as text/html for a page",
        ),
        (
            "HTTP/1.1 302 Found\r\nLocation: https://example.test/start?private-canary\r\nContent-Length: 0\r\n\r\n",
            "guidance.redirect",
            "Check where the site redirects",
        ),
    ] {
        // The JSON report comes first, so the other formats can be held to it.
        let mut asking = 0;
        for args in [vec!["--json"], vec![], vec!["--markdown"]] {
            let output = audited_response(&args, None, response);
            // All fixtures use HTTP, whose warning still determines exit code 1.
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stderr.is_empty());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(!text.contains("private-canary"));
            assert!(text.contains("/private-path") && !text.contains("token="));
            if args.contains(&"--json") {
                let json: serde_json::Value = report_of(text.as_bytes());
                let findings = json["findings"].as_array().unwrap();
                assert_eq!(findings.len(), header_audit::check_ids().len());
                assert!(findings.iter().all(|f| f["guidanceKey"].is_string()));
                let csp = findings.iter().find(|f| f["id"] == "csp").unwrap();
                assert_eq!(csp["guidanceKey"], expected_key);
                assert!(asks_for_action(&csp["status"]));
                asking = asking_count(&json);
            } else {
                assert_eq!(text.matches("What to do").count(), asking);
                assert!(text.contains(expected_text));
                assert!(!text.contains("guidance."));
            }
        }
    }
}

#[test]
fn referrer_policy_results_survive_http_and_all_cli_output_formats() {
    for (response, status, detail, explanation) in [
        (
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nReferrer-Policy: no-referrer, unsafe-url, private-canary\r\n\r\n",
            "warning",
            "detail.referrerUnsafeUrl",
            "goes to every other site, even over plain HTTP",
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nReferrer-Policy: no-referrer\r\nReferrer-Policy: unsafe-url\r\n\r\n",
            "review",
            "detail.referrerRepeated",
            "the audit cannot tell which value browsers use",
        ),
    ] {
        for args in [vec![], vec!["--json"], vec!["--markdown"]] {
            let result = audited_response(&args, None, response);
            // HTTP and missing document headers also contribute warnings to this fixture.
            assert_eq!(result.status.code(), Some(1));
            assert!(result.stderr.is_empty());
            let text = String::from_utf8(result.stdout).unwrap();
            assert!(!text.contains("canary"));
            assert!(!text.contains("no-referrer, unsafe-url"));
            if args.contains(&"--json") {
                let report: serde_json::Value = report_of(text.as_bytes());
                let findings = report["findings"].as_array().unwrap();
                assert_eq!(findings.len(), header_audit::check_ids().len());
                let finding = findings.iter().find(|f| f["id"] == "referrer").unwrap();
                assert_eq!(finding["status"], status);
                assert_eq!(finding["detailKey"], detail);
            } else {
                assert!(
                    text.contains(explanation),
                    "missing explanation for {detail} in {args:?}"
                );
            }
        }
    }
}

#[test]
fn content_type_uncertainty_survives_http_and_all_cli_output_formats() {
    for (response, status, detail, explanation, declaration) in [
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Private-Value: private-canary\r\n\r\n",
            "review",
            "detail.contentTypeUncertain",
            "is missing, repeated or unreadable, so this check",
            serde_json::json!("missing"),
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: application/json\r\nContent-Type: text/html\r\n\r\n",
            "review",
            "detail.contentTypeUncertain",
            "is missing, repeated or unreadable, so this check",
            serde_json::json!("repeated"),
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: application/json; x=private-canary, text/html\r\n\r\n",
            "review",
            "detail.contentTypeUncertain",
            "is missing, repeated or unreadable, so this check",
            serde_json::json!("unsupported"),
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: Application/JSON; x=\"private-canary, text/html\"\r\n\r\n",
            "notApplicable",
            "detail.documentOnly",
            "and the response is another kind of file",
            serde_json::json!({"mediaType": "application/json"}),
        ),
    ] {
        for args in [vec![], vec!["--json"], vec!["--markdown"]] {
            let result = audited_response(&args, None, response);
            // The local HTTP fixture has a transport warning independently of type.
            assert_eq!(result.status.code(), Some(1));
            assert!(result.stderr.is_empty());
            let text = String::from_utf8(result.stdout).unwrap();
            assert!(!text.contains("canary"));
            if args.contains(&"--json") {
                let report: serde_json::Value = report_of(text.as_bytes());
                assert_eq!(report["settings"]["contentType"], declaration);
                let findings = report["findings"].as_array().unwrap();
                assert_eq!(findings.len(), header_audit::check_ids().len());
                for id in ["csp", "referrer", "framing", "permissions"] {
                    let finding = findings.iter().find(|f| f["id"] == id).unwrap();
                    assert_eq!(finding["status"], status, "{id}");
                    assert_eq!(finding["detailKey"], detail, "{id}");
                }
            } else {
                assert_eq!(text.matches(explanation).count(), 8, "{args:?}");
                if declaration.is_object() {
                    let expected = if args.contains(&"--markdown") {
                        ": `application/json`\n"
                    } else {
                        "Declared Content-Type (type/subtype): application/json"
                    };
                    assert!(text.contains(expected), "{args:?}");
                }
            }
        }
    }
}
