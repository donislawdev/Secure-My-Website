//! What a Content-Security-Policy says, in every output and in a saved report.

use crate::support::{
    asking_count, audited_response, complete_with_open_stdin, report_of, scan_bytes,
};

#[test]
fn csp_url_assessments_survive_live_output_and_offline_reopening() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Content-Security-Policy: default-src 'none'; sandbox allow-scripts allow-forms; upgrade-insecure-requests; require-trusted-types-for 'script'; trusted-types App default\r\n",
        "Content-Security-Policy-Report-Only: object-src https:; base-uri 'self'; form-action 'none'; sandbox; upgrade-insecure-requests 0; require-trusted-types-for 'script' unknown; trusted-types * 'allow-duplicates' 'none'\r\n",
        "Content-Length: 0\r\n\r\n"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("url-assessments.json");
    let json = audited_response(&["--json"], None, response);
    assert_eq!(json.status.code(), Some(1));
    assert!(json.stderr.is_empty());
    let data: serde_json::Value = report_of(&json.stdout);
    assert_eq!(
        data["findings"].as_array().unwrap().len(),
        header_audit::check_ids().len()
    );
    assert_eq!(
        data["settings"]["csp"]["enforced"]["policies"][0]["directives"],
        serde_json::json!({"default-src": ["value.cspNone"], "sandbox": ["value.sandboxForms", "value.sandboxScripts"], "upgrade-insecure-requests": ["value.cspUpgrade"], "require-trusted-types-for": ["value.cspTrustedTypesScript"], "trusted-types": ["value.cspPolicyNames"]})
    );
    assert_eq!(
        data["settings"]["csp"]["enforced"]["policies"][0]["trustedTypesPolicyNames"],
        serde_json::json!(["App", "default"])
    );
    std::fs::write(&path, json.stdout).unwrap();
    let reopened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let t = header_audit::text::english;
    for output in [
        reopened,
        audited_response(&[], None, response),
        audited_response(&["--markdown"], None, response),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap().replace('\\', "");
        for (source, key) in [
            ("default-src", "csp.urlNoMatch"),
            ("object-src", "csp.urlBroad"),
            ("base-uri", "csp.urlSelf"),
            ("form-action", "csp.urlNoMatch"),
        ] {
            let summary = t("csp.urlSelected")
                .replace("{assessment}", t(key))
                .replace("{name}", source);
            assert_eq!(text.matches(&summary).count(), 1);
        }
        assert_eq!(text.matches(t("csp.baseMissing")).count(), 1);
        assert_eq!(text.matches(t("csp.formMissing")).count(), 1);
        assert_eq!(text.matches(t("csp.reportOnlyNotice")).count(), 3);
        for key in [
            "csp.sandboxScriptsException",
            "csp.sandboxFormsException",
            "csp.sandboxOriginRestricted",
            "csp.sandboxIgnored",
            "csp.upgradeRequested",
            "csp.upgradeIgnored",
            "csp.upgradeArguments",
            "csp.upgradeTransport",
            "csp.trustedTypesRequired",
            "csp.trustedTypesReported",
            "csp.trustedTypesOther",
            "csp.policyAnyName",
            "csp.policyListedNames",
            "csp.policyNoneMixed",
            "csp.policyDuplicates",
            "csp.policyUnique",
            "csp.policyReportOnly",
        ] {
            assert_eq!(text.matches(t(key)).count(), 1);
        }
        assert!(!text.contains(t("csp.sandboxScriptsRestricted")));
        assert!(text.contains(&t("csp.policyName").replace("{name}", "App")));
    }
}

#[test]
fn csp_compilation_details_survive_live_output_and_offline_reopening() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Content-Security-Policy: script-src 'unsafe-eval' 'wasm-unsafe-eval'; script-src-elem 'unsafe-eval'\r\n",
        "Content-Security-Policy-Report-Only: default-src 'wasm-unsafe-eval'\r\n",
        "Content-Length: 0\r\n\r\n"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("compilation.json");
    let json = audited_response(&["--json"], None, response);
    assert_eq!(json.status.code(), Some(1));
    assert!(json.stderr.is_empty());
    let data: serde_json::Value = report_of(&json.stdout);
    assert_eq!(
        data["settings"]["csp"]["enforced"]["policies"][0]["directives"]["script-src"],
        serde_json::json!(["value.cspEval", "value.cspWasmEval"])
    );
    std::fs::write(&path, json.stdout).unwrap();
    let reopened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    for output in [
        reopened,
        audited_response(&[], None, response),
        audited_response(&["--markdown"], None, response),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap().replace('\\', "");
        for (key, count) in [
            ("csp.evalBroad", 1),
            ("csp.evalWasm", 1),
            ("csp.evalWasmRedundant", 1),
            ("csp.evalScope", 2),
            ("csp.evalNotSelected", 1),
        ] {
            assert_eq!(
                text.matches(header_audit::text::english(key)).count(),
                count
            );
        }
    }
}

#[test]
fn csp_unsafe_hashes_explanations_survive_live_output_and_offline_reopening() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Content-Security-Policy: script-src 'unsafe-hashes' 'sha256-private-canary'; style-src-attr 'unsafe-hashes' 'unsafe-inline'\r\n",
        "Content-Security-Policy-Report-Only: script-src-attr 'unsafe-hashes'\r\n",
        "Content-Length: 0\r\n\r\n"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("unsafe-hashes.json");
    let json = audited_response(&["--json"], None, response);
    assert_eq!(json.status.code(), Some(1));
    assert!(json.stderr.is_empty());
    let data: serde_json::Value = report_of(&json.stdout);
    assert_eq!(
        data["settings"]["csp"]["enforced"]["policies"][0]["directives"]["script-src"],
        serde_json::json!(["value.cspUnsafeHashes", "value.cspHash"])
    );
    assert!(
        !std::str::from_utf8(&json.stdout)
            .unwrap()
            .contains("private-canary")
    );
    std::fs::write(&path, json.stdout).unwrap();
    let reopened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    for output in [
        reopened,
        audited_response(&[], None, response),
        audited_response(&["--markdown"], None, response),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap().replace('\\', "");
        let t = header_audit::text::english;
        for (context, count) in [
            ("csp.context.handlers", 2),
            ("csp.context.styleAttributes", 1),
        ] {
            assert_eq!(
                text.matches(&t("csp.unsafeHashesAttributes").replace("{contexts}", t(context)))
                    .count(),
                count
            );
        }
        assert_eq!(text.matches(t("csp.unsafeHashesNoHash")).count(), 2);
        assert_eq!(
            text.matches(
                &t("csp.unsafeHashesBroadInline")
                    .replace("{contexts}", t("csp.context.styleAttributes"))
            )
            .count(),
            1
        );
        assert!(!text.contains("private-canary"));
    }
}

#[test]
fn csp_strict_dynamic_explanations_survive_live_output_and_offline_reopening() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Content-Security-Policy: script-src 'strict-dynamic' https:; script-src-attr 'unsafe-inline'\r\n",
        "Content-Security-Policy: script-src 'nonce-private-canary'\r\n",
        "Content-Security-Policy-Report-Only: script-src-attr 'strict-dynamic' 'sha256-YQ=='\r\n",
        "Content-Length: 0\r\n\r\n"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("strict-dynamic.json");
    let json = audited_response(&["--json"], None, response);
    assert_eq!(json.status.code(), Some(1));
    assert!(
        !std::str::from_utf8(&json.stdout)
            .unwrap()
            .contains("private-canary")
    );
    std::fs::write(&path, json.stdout).unwrap();
    let reopened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let live = audited_response(&[], None, response);
    let md = audited_response(&["--markdown"], None, response);
    for output in [reopened, live, md] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap().replace('\\', "");
        for key in [
            "csp.strictDynamicScripts",
            "csp.strictDynamicTrust",
            "csp.strictDynamicNoSeed",
            "csp.strictDynamicHandlers",
        ] {
            assert_eq!(text.matches(header_audit::text::english(key)).count(), 1);
        }
        assert!(!text.contains("private-canary"));
    }
}

#[test]
fn csp_inline_explanations_survive_live_output_and_offline_reopening() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Content-Security-Policy: script-src 'unsafe-inline' 'nonce-private-canary'; script-src-attr 'unsafe-inline'\r\n",
        "Content-Security-Policy: script-src 'unsafe-inline'\r\n",
        "Content-Security-Policy-Report-Only: style-src 'unsafe-inline' 'sha256-YQ=='\r\n",
        "Content-Length: 0\r\n\r\n"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("inline-notes.json");
    let json = audited_response(&["--json"], None, response);
    assert_eq!(json.status.code(), Some(1));
    std::fs::write(&path, json.stdout).unwrap();
    let reopened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let live = audited_response(&[], None, response);
    let md = audited_response(&["--markdown"], None, response);
    for output in [reopened, live, md] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap().replace('\\', "");
        let t = header_audit::text::english;
        for contexts in [
            t("csp.inline.scripts").to_owned(),
            format!(
                "{}, {}",
                t("csp.inline.styles"),
                t("csp.context.styleAttributes")
            ),
        ] {
            let note = t("csp.inlineOverride").replace("{contexts}", &contexts);
            assert_eq!(text.matches(&note).count(), 1);
        }
        assert_eq!(text.matches(t("csp.inlineAttributes")).count(), 1);
        assert!(!text.contains("private-canary"));
    }
}

#[test]
fn csp_none_explanations_survive_live_output_and_offline_reopening() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Content-Security-Policy: script-src 'none' https://cdn.example.test; img-src 'none'; IMG-SRC *\r\n",
        "Content-Security-Policy: script-src 'none'\r\n",
        "Content-Security-Policy-Report-Only: script-src 'none' 'future-keyword'\r\n",
        "Content-Length: 0\r\n\r\n"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mixed-none.json");
    let json = audited_response(&["--json"], None, response);
    assert_eq!(json.status.code(), Some(1));
    std::fs::write(&path, json.stdout).unwrap();
    let reopened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let live = audited_response(&[], None, response);
    let md = audited_response(&["--markdown"], None, response);
    for output in [reopened, live, md] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap().replace('\\', "");
        for key in ["csp.noneMixed", "csp.noneUnrecognized"] {
            assert_eq!(text.matches(header_audit::text::english(key)).count(), 1);
        }
        assert!(text.contains("https://cdn.example.test"));
        assert!(!text.contains("future-keyword"));
    }
}

#[test]
fn csp_inventory_survives_reopening_without_merging_policies_or_copying_secrets() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
        "Content-Security-Policy: script-src 'none'; SCRIPT-SRC *\r\n",
        "Content-Security-Policy: script-src 'self' https://CDN.example.test:443/private-canary, img-src data: *.images.test:*\r\n",
        "Content-Security-Policy-Report-Only: script-src 'unsafe-inline' 'strict-dynamic' ",
        "'nonce-private-canary' 'sha256-private-canary' https://preview.test; report-uri /private-canary; SCRIPT-SRC https://ignored-canary.test; script-src\r\n",
        "Content-Length: 0\r\n\r\n"
    );
    let saved = audited_response(&["--json"], None, response);
    assert_eq!(saved.status.code(), Some(1));
    assert!(
        !std::str::from_utf8(&saved.stdout)
            .unwrap()
            .contains("private-canary")
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policies.json");
    std::fs::write(&path, &saved.stdout).unwrap();
    let view = || complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let text = String::from_utf8(view().stdout).unwrap();
    for expected in [
        "Enforcing #1 · script-src: 'none'",
        "Enforcing #2 · script-src: 'self'",
        "Enforcing #3 · img-src: data:",
        "Report-Only #1 · script-src: 'unsafe-inline', 'strict-dynamic', Hash source, https://preview.test, Nonce source",
        "Report-Only #1: Additional directives",
        "https://cdn.example.test:443 (path omitted)",
        "*.images.test:*",
        "https://preview.test",
        "Fallback for: Script elements, Event handlers, Workers",
        "Enforcing #3 · No source directive for: Script elements, Event handlers",
        "Direct: Images",
        header_audit::text::english("csp.hostScope"),
        "Enforcing #1 · Ignored directive repeats: script-src: 1",
        "Enforcing #2 · Ignored directive repeats: None among the recognized directives",
        "Report-Only #1 · Ignored directive repeats: script-src: 2",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    let md = audited_response(&["--markdown"], None, response);
    let md = String::from_utf8(md.stdout).unwrap().replace('\\', "");
    assert!(md.contains("- Enforcing #1 · script-src:\n  - `'none'`\n  - `Fallback for: Script elements, Event handlers, Workers`\n  - `Direct: JavaScript from text and WebAssembly`\n"));
    assert!(md.contains("- Report-Only #1 · script-src:"));
    assert!(!md.contains("private-canary"));
    assert!(!md.contains("ignored-canary"));
    assert!(!text.contains("ignored-canary"));
    assert!(md.contains("- Report-Only #1 · Ignored directive repeats: `script-src: 2`\n"));
    assert!(md.contains("https://cdn.example.test:443 (path omitted)"));
    assert!(md.contains("*.images.test:*"));
    let mut input: serde_json::Value = report_of(&saved.stdout);
    assert_eq!(
        input["settings"]["csp"]["enforced"]["policies"][0]["duplicateDirectives"]["script-src"],
        1
    );
    assert_eq!(
        input["settings"]["csp"]["reportOnly"]["policies"][0]["duplicateDirectives"]["script-src"],
        2
    );
    assert!(!input.to_string().contains("ignored-canary"));
    input["settings"]["csp"]["enforced"]["policies"][0]["directives"]["script-src"][0] =
        "value.anyOrigin".into();
    std::fs::write(path.as_path(), scan_bytes(&input)).unwrap();
    let invalid = view();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
}

#[test]
fn csp_script_details_survive_http_and_all_cli_output_formats() {
    for (response, detail, guidance, expected_text) in [
        (
            // The nonce makes browsers ignore unsafe-inline, unsafe-eval remains.
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src 'unsafe-inline' 'unsafe-eval' 'nonce-private-canary'\r\nContent-Length: 0\r\n\r\n",
            "detail.cspEval",
            "guidance.cspScriptKeywords",
            "so scripts can turn text into code",
        ),
        (
            // Browsers apply both, so the second one takes away unsafe-inline alone.
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src 'unsafe-inline' 'unsafe-eval'\r\nContent-Security-Policy: script-src 'unsafe-eval'\r\nContent-Length: 0\r\n\r\n",
            "detail.cspEval",
            "guidance.cspScriptKeywords",
            "so scripts can turn text into code",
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
            if args.contains(&"--json") {
                let json: serde_json::Value = report_of(text.as_bytes());
                let findings = json["findings"].as_array().unwrap();
                assert_eq!(findings.len(), header_audit::check_ids().len());
                let csp = findings.iter().find(|f| f["id"] == "csp").unwrap();
                assert_eq!(csp["status"], "review");
                assert_eq!(csp["detailKey"], detail);
                assert_eq!(csp["guidanceKey"], guidance);
                asking = asking_count(&json);
            } else {
                assert!(text.contains(expected_text));
                assert_eq!(text.matches("What to do").count(), asking);
            }
        }
    }
}

#[test]
fn csp_frame_policy_precedence_survives_http_and_all_cli_output_formats() {
    let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors *; report-uri https://private-canary.test/report; script-src 'nonce-private-canary'\r\n\r\n";
    for args in [vec![], vec!["--json"], vec!["--markdown"]] {
        let result = audited_response(&args, None, response);
        // The fixture intentionally uses HTTP, so transport warnings still give exit 1.
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stderr.is_empty());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(!text.contains("private-canary"));
        // Violation reporting names the directive and counts its addresses, but
        // never shows them.
        assert!(!text.contains("report-uri https"));
        if args.contains(&"--json") {
            let report: serde_json::Value = report_of(text.as_bytes());
            let findings = report["findings"].as_array().unwrap();
            assert_eq!(findings.len(), header_audit::check_ids().len());
            let finding = findings.iter().find(|f| f["id"] == "framing").unwrap();
            assert_eq!(finding["status"], "warning");
            assert_eq!(finding["detailKey"], "detail.framingCspAny");
        } else {
            assert!(text.contains("and browsers then ignore X-Frame-Options"));
        }
    }
}
