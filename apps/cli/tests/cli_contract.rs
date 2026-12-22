use std::process::Command;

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
fn saved_settings_match_the_live_response_and_token_export_requires_a_named_file() {
    let r = audited_response(
        &["--json"],
        None,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nPermissions-Policy: camera=(), microphone=*, geolocation=self\r\nAccess-Control-Allow-Origin: https://client.test\r\nVary: Origin\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(r.status.code(), Some(1));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("details.json");
    std::fs::write(&path, r.stdout).unwrap();
    let opened = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
    let text = String::from_utf8(opened.stdout).unwrap();
    for setting in [
        "Camera: No origins ()",
        "Microphone: Any origin (*)",
        "https://client.test",
        "Origin listed",
    ] {
        assert!(text.contains(setting), "{setting}");
    }
    for args in [
        vec![
            "https://example.test",
            "--bearer-stdin",
            "--json",
            "--include-token",
        ],
        vec![
            "https://example.test",
            "--bearer-stdin",
            "--markdown",
            "--include-token",
            "--output",
            "-",
        ],
        vec![
            "https://example.test",
            "--json",
            "--include-token",
            "--output",
            "unused.json",
        ],
    ] {
        let rejected = complete_with_open_stdin(&args, b"");
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
    }
}

#[test]
fn response_protocol_and_optional_probe_survive_export_and_offline_viewing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.json");
    for (response, args, version, probe) in [
        (
            "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
            vec!["--json"],
            "HTTP/1.0",
            "notTested",
        ),
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            vec!["--json", "--probe-http3"],
            "HTTP/1.1",
            "requiresHttps",
        ),
    ] {
        let result = audited_response(&args, None, response);
        assert_eq!(result.status.code(), Some(1));
        let mut report: serde_json::Value = report_of(&result.stdout);
        assert_eq!(report["httpVersion"], version);
        assert_eq!(report["http3Probe"], probe);
        std::fs::write(&path, &result.stdout).unwrap();
        let view = |args: &[&str]| complete_with_open_stdin(args, b"");
        let open = ["--report", path.to_str().unwrap()];
        let text = String::from_utf8(view(&open).stdout).unwrap();
        let fact = |text: &str, label: &str| {
            text.lines()
                .find(|line| line.trim_start().starts_with(label))
                .map(|line| line.trim_start()[label.len()..].trim().to_owned())
                .unwrap()
        };
        assert_eq!(fact(&text, "Response protocol"), version);
        let rejected = view(&["--report", open[1], "--probe-http3"]);
        assert!(rejected.stdout.is_empty());
        assert_eq!(rejected.status.code(), Some(2));
        // A version this build does not name is reported as such. The probe result is required.
        let object = report.as_object_mut().unwrap();
        object.remove("httpVersion");
        std::fs::write(&path, scan_bytes(&report)).unwrap();
        let unnamed = String::from_utf8(view(&open).stdout).unwrap();
        assert_eq!(fact(&unnamed, "Response protocol"), "Unrecognized version");
        report.as_object_mut().unwrap().remove("http3Probe");
        std::fs::write(&path, scan_bytes(&report)).unwrap();
        let incomplete = view(&open);
        assert!(incomplete.stdout.is_empty());
        assert_eq!(incomplete.status.code(), Some(2));
    }
}

#[test]
fn a_failed_https_audit_only_probes_the_entered_origin_when_requested() {
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = std::net::UdpSocket::bind(addr).unwrap();
    udp.set_nonblocking(true).unwrap();
    drop(tcp);
    let url = format!("https://{addr}/private-canary");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
            .args(args)
            .output()
            .unwrap()
    };
    let normal = run(&[&url]);
    assert_eq!(normal.status.code(), Some(2));
    assert_eq!(
        udp.recv(&mut [0; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let explicit = run(&[&url, "--probe-http3", "--json"]);
    assert_eq!(explicit.status.code(), Some(2));
    assert!(explicit.stdout.is_empty());
    let text = String::from_utf8(explicit.stderr).unwrap();
    assert!(text.contains("HTTP/3 availability on the entered HTTPS host and port: Not confirmed within the time limit"));
    assert!(!text.contains("private-canary"));
    assert!(udp.recv(&mut [0; 2048]).unwrap() > 0);
}

#[test]
fn compare_saved_reports_by_id_offline_without_promoting_differences_to_warnings() {
    let directory = tempfile::tempdir().unwrap();
    let a = directory.path().join("private-first.json");
    let b = directory.path().join("private-second.json");
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let original = audited_output(&["--json"], None);
    let mut first: serde_json::Value = report_of(&original.stdout);
    first["origin"] = format!("https://{}", trap.local_addr().unwrap()).into();
    first["unknown"] = "private-canary".into();
    let bytes = scan_bytes(&first);
    std::fs::write(&a, &bytes).unwrap();
    let args = [
        "--report",
        a.to_str().unwrap(),
        "--compare",
        b.to_str().unwrap(),
    ];
    let check = |second: &serde_json::Value| {
        let input = scan_bytes(second);
        std::fs::write(&b, &input).unwrap();
        let output = complete_with_open_stdin(&args, b"");
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("private-"));
        assert_eq!(std::fs::read(&b).unwrap(), input);
        text
    };
    let mut second = first.clone();
    second["findings"].as_array_mut().unwrap().reverse();
    second["elapsedMs"] = 999.into();
    second["headerCount"] = 22.into();
    let same = check(&second);
    assert!(same.contains("Every check has the same recorded status"));
    assert!(!same.contains("response contexts differ"));
    second["httpStatus"] = 403.into();
    second["authentication"] = "bearer".into();
    let changed_context = check(&second);
    assert!(changed_context.contains("response contexts differ"));
    // Facts sit in two columns: the label, the first report, then the second.
    let row = |text: &str, label: &str| {
        text.lines()
            .find(|line| line.trim_start().starts_with(label))
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap()
    };
    assert!(row(&changed_context, "HTTP status").ends_with(" 403"));
    assert!(row(&changed_context, "Access").ends_with("No token Bearer token"));
    assert!(changed_context.contains("Every check has the same recorded status"));
    for finding in second["findings"].as_array_mut().unwrap() {
        match finding["id"].as_str().unwrap() {
            "hsts" => finding["detailKey"] = "detail.hstsMissing".into(),
            "csp" => finding["guidanceKey"] = "guidance.cspInspect".into(),
            "https" => finding["status"] = "review".into(),
            _ => {}
        }
    }
    let changed = check(&second);
    assert!(changed.contains("Checks with differences: 3 of 20"));
    assert!(!changed.contains("New warnings:"));
    // Only a side that asks for action says what to do.
    let asking = |report: &serde_json::Value| {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| ["https", "hsts", "csp"].contains(&f["id"].as_str().unwrap()))
            .filter(|f| asks_for_action(&f["status"]))
            .count()
    };
    let expected = asking(&first) + asking(&second);
    assert!(expected > 0);
    assert_eq!(changed.matches("What to do:").count(), expected);
    let titles: Vec<_> = ["check.https", "check.hsts", "check.csp"]
        .map(|key| {
            changed
                .lines()
                .position(|line| line.starts_with(header_audit::text::english(key)))
                .unwrap()
        })
        .into();
    assert!(titles.is_sorted());
    assert!(changed.contains(header_audit::text::english("detail.hstsMissing")));
    assert!(changed.contains(header_audit::text::english("guidance.cspInspect")));
    assert_eq!(std::fs::read(&a).unwrap(), bytes);
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn compare_rejects_invalid_files_and_incompatible_modes_without_partial_output() {
    let directory = tempfile::tempdir().unwrap();
    let a = directory.path().join("private-first.json");
    let b = directory.path().join("private-second.json");
    let valid = audited_output(&["--json"], None).stdout;
    std::fs::write(&a, &valid).unwrap();
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    for contents in [b"private-invalid".to_vec(), vec![b' '; 131_073]] {
        std::fs::write(b, &contents).unwrap();
        for (first, second) in [(a, b), (b, a)] {
            let output = complete_with_open_stdin(&["--report", first, "--compare", second], b"");
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert!(
                !String::from_utf8(output.stderr)
                    .unwrap()
                    .contains("private-")
            );
        }
        assert_eq!(std::fs::read(b).unwrap(), contents);
    }
    for args in [
        vec!["--compare", a],
        vec!["--report", a, "--compare"],
        vec!["--compare", a, "--compare", a, "--report", a],
        vec!["--report", a, "--compare", a, "--status", "review"],
        vec!["--report", a, "--compare", a, "--json"],
        vec!["--report", a, "--compare", a, "--bearer-stdin"],
        vec!["https://example.test", "--compare", a],
    ] {
        let output = complete_with_open_stdin(&args, b"");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains("usage"));
    }
    assert_eq!(std::fs::read(a).unwrap(), valid);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
}

/// Runs the program and checks that it never prints the names of the report files.
fn cli_without_paths(args: &[&str]) -> (Option<i32>, String, String) {
    let (code, stdout, stderr) = cli(args);
    assert!(!stdout.contains("private-"), "{stdout}");
    (code, stdout, stderr)
}

/// The page of [`SCAN_PAGE`] with a cookie browsers reject, which is one more warning.
const REJECTED_COOKIE_PAGE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: __Host-sid=private-canary; Secure; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn new_warnings(count: usize) -> String {
    header_audit::text::english("compare.newWarnings").replace("{count}", &count.to_string())
}

#[test]
fn baseline_gate_fails_only_for_warnings_the_baseline_did_not_have() {
    use header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let baseline = directory.path().join("private-baseline.json");
    let current = directory.path().join("private-current.json");
    let (baseline, current) = (baseline.to_str().unwrap(), current.to_str().unwrap());
    let (address, worker) = serve_in_order(&[SCAN_PAGE, SCAN_PAGE, REJECTED_COOKIE_PAGE]);
    let (code, stdout, _) = cli_without_paths(&[&address, "--json", "--output", baseline]);
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
    let saved: serde_json::Value = report_of(&std::fs::read(baseline).unwrap());
    let warnings = saved["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["status"] == "warning")
        .count();
    assert!(warnings > 0);
    let repeated = english("compare.repeatedWarnings").replace("{count}", &warnings.to_string());

    // Known warnings alone keep exit code 0, and the output says they are still there.
    let (code, stdout, stderr) = cli_without_paths(&[&address, "--baseline", baseline]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for expected in [
        english("compare.baselineTitle"),
        english("compare.baselineNotice"),
        english("compare.thisAudit"),
        english("compare.noChanges"),
        &new_warnings(0),
        &repeated,
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }
    assert!(!stdout.contains(english("import.notice")));
    assert!(!stdout.contains(english("compare.differentContext")));

    // The comparison owns stdout, so a report format must go to a file.
    let gate = [address.as_str(), "--baseline", baseline];
    let (code, stdout, stderr) =
        cli_without_paths(&[&gate[..], &["--markdown", "--output", "-"]].concat());
    assert_eq!((code, stdout.as_str()), (Some(2), ""));
    assert!(stderr.contains(english("error.baselineOutput")));

    let (code, stdout, stderr) =
        cli_without_paths(&[&gate[..], &["--json", "--output", current]].concat());
    worker.join().unwrap();
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stderr.contains(english("export.saved")));
    let tagged = stdout
        .lines()
        .find(|line| line.starts_with(english("check.cookies")))
        .unwrap();
    let tag = format!("|  {}", english("compare.newWarning"));
    assert!(tagged.ends_with(&tag), "{tagged}");
    assert_eq!(stdout.matches(&tag).count(), 1);
    assert!(stdout.contains(&new_warnings(1)) && stdout.contains(&repeated));
    assert!(stdout.contains("Checks with differences: 1 of 20"));
    let saved = std::fs::read_to_string(current).unwrap();
    assert!(!saved.contains("private-canary"));
}

#[test]
fn baseline_gate_holds_for_saved_reports_in_both_directions() {
    use header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let baseline = directory.path().join("private-baseline.json");
    let current = directory.path().join("private-current.json");
    let (baseline, current) = (baseline.to_str().unwrap(), current.to_str().unwrap());
    let (address, worker) = serve_in_order(&[SCAN_PAGE, REJECTED_COOKIE_PAGE]);
    for path in [baseline, current] {
        let (code, stdout, _) = cli_without_paths(&[&address, "--json", "--output", path]);
        assert_eq!((code, stdout.as_str()), (Some(1), ""));
    }
    worker.join().unwrap();
    let saved = std::fs::read(current).unwrap();

    let (code, stdout, _) = cli_without_paths(&["--report", current, "--baseline", baseline]);
    assert_eq!(code, Some(1));
    assert!(stdout.contains(english("compare.currentReport")));
    assert!(stdout.contains(&new_warnings(1)));
    assert!(stdout.contains(english("import.notice")));
    let (code, stdout, _) = cli_without_paths(&["--report", baseline, "--baseline", current]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(&new_warnings(0)));
    let tag = format!("|  {}", english("compare.newWarning"));
    assert!(!stdout.contains(&tag));
    // A plain comparison is no gate.
    let (code, stdout, _) = cli_without_paths(&["--report", current, "--compare", baseline]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(english("compare.title")));
    assert!(!stdout.contains(english("compare.baselineTitle")));
    assert!(!stdout.contains("New warnings:"));
    assert_eq!(std::fs::read(current).unwrap(), saved);
}

#[test]
fn baseline_problems_stop_before_the_token_and_any_request() {
    use header_audit::text::english;
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("https://{}", trap.local_addr().unwrap());
    let url = url.as_str();
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    let (valid, invalid, missing, created) = (
        path("private-valid.json"),
        path("private-invalid.json"),
        path("private-missing.json"),
        path("private-new.json"),
    );
    std::fs::write(&valid, audited_output(&["--json"], None).stdout).unwrap();
    std::fs::write(&invalid, b"private-invalid").unwrap();
    let (valid, invalid, missing, created) = (&*valid, &*invalid, &*missing, &*created);
    let expect_failure = |args: &[&str], message: &str| {
        let output = complete_with_open_stdin(args, b"");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains("private-"), "{stderr}");
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    };
    for (baseline, message) in [
        (invalid, english("error.importInvalid")),
        (missing, english("error.importRead")),
    ] {
        for extra in [
            &[][..],
            &["--bearer-stdin"],
            &["--json", "--output", created, "--dry-run"],
        ] {
            let mut args = vec![url, "--baseline", baseline];
            args.extend(extra);
            expect_failure(&args, message);
        }
        expect_failure(&["--report", valid, "--baseline", baseline], message);
    }
    for args in [
        &[url, "--baseline"][..],
        &["--baseline", valid],
        &[url, "--baseline", valid, "--baseline", valid],
        &[url, "--baseline", valid, "--status", "warning"],
        &[url, "--baseline", "--json"],
        &["--report", valid, "--baseline", valid, "--compare", valid],
        &[
            "--report",
            valid,
            "--baseline",
            valid,
            "--json",
            "--output",
            created,
        ],
    ] {
        expect_failure(args, "usage");
    }
    for args in [
        &[url, "--baseline", valid, "--json"][..],
        &[url, "--baseline", valid, "--html", "--output", "-"],
    ] {
        expect_failure(args, english("error.baselineOutput"));
    }
    let preview = complete_with_open_stdin(
        &[
            url,
            "--baseline",
            valid,
            "--json",
            "--output",
            created,
            "--dry-run",
        ],
        b"",
    );
    assert_eq!(preview.status.code(), Some(0));
    let text = String::from_utf8(preview.stdout).unwrap();
    assert!(text.contains("Baseline argument (escaped): "), "{text}");
    assert!(text.contains("exit code 1 will mean at least one new warning"));
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
}

#[test]
fn saved_report_viewing_is_offline_read_only_and_does_not_read_stdin() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-path-canary.json");
    let findings: Vec<_> = header_audit::check_ids()
        .iter()
        .map(|id| serde_json::json!({"id":id, "titleKey":format!("check.{id}"),
            "status":"review", "detailKey":"detail.redirectStopped", "guidanceKey":"guidance.redirect"}))
        .collect();
    let mut value = serde_json::json!({
        "schemaVersion": 3, "authentication": "bearer", "settings": {"facts": []},
        "origin": format!("https://{}", trap.local_addr().unwrap()), "http3Probe": "notTested",
        "httpStatus": 200, "redirectsFollowed": 0, "redirectStopped": false,
        "headerCount": 0, "elapsedMs": 0, "unknownToken": "private-token-canary",
        "findings": findings
    });
    for expected_code in [0, 1] {
        if expected_code == 1 {
            value["findings"][0]["status"] = serde_json::json!("warning");
        }
        let original = scan_bytes(&value);
        std::fs::write(&path, &original).unwrap();
        let output = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
        assert_eq!(output.status.code(), Some(expected_code));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.starts_with("Saved report - read only."));
        assert!(text.contains("No website request was made"));
        assert_eq!(
            text.matches("What to do:").count(),
            header_audit::check_ids().len()
        );
        assert!(!text.contains("private-token-canary"));
        assert!(!text.contains("private-path-canary"));
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    for flags in [
        vec!["--json"],
        vec!["--markdown"],
        vec!["--bearer-stdin"],
        vec!["--dry-run"],
        vec!["--output", "new.json"],
        vec!["https://example.test"],
        vec!["--report", "other.json"],
    ] {
        let mut args = vec!["--report", path.to_str().unwrap()];
        args.extend(flags);
        let output = complete_with_open_stdin(&args, b"");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains("usage"));
    }
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn saved_report_errors_do_not_echo_paths_or_file_content() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-path-canary.json");
    for bytes in [b"private-content-canary".to_vec(), vec![b' '; 65_537]] {
        std::fs::write(&path, bytes).unwrap();
        let output = complete_with_open_stdin(&["--report", path.to_str().unwrap()], b"");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!error.contains("canary"));
        assert!(error.contains("report"));
    }
    let output = complete_with_open_stdin(&["--report", directory.path().to_str().unwrap()], b"");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

fn complete_with_open_stdin(args: &[&str], input: &[u8]) -> std::process::Output {
    use std::{
        io::Write,
        process::Stdio,
        time::{Duration, Instant},
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    stdin.flush().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= until {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("CLI waited for stdin EOF or made an unexpected request");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn bearer_preview_and_cleartext_rejection_do_not_read_stdin_or_connect() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let address = trap.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.json");
    let preview = complete_with_open_stdin(
        &[
            &format!("https://{address}/account?key=private-canary"),
            "--bearer-stdin",
            "--json",
            "--output",
            path.to_str().unwrap(),
            "--dry-run",
        ],
        b"",
    );
    assert!(preview.status.success());
    assert!(preview.stderr.is_empty());
    let text = String::from_utf8(preview.stdout).unwrap();
    assert!(text.contains("No token is read"));
    assert!(text.contains("Bearer token"));
    assert!(text.contains(&format!("  1. https://{address}/account\n")));
    assert!(!text.contains("private-canary"));
    assert!(!path.exists());
    let rejection =
        complete_with_open_stdin(&[&format!("http://{address}"), "--bearer-stdin"], b"");
    assert_eq!(rejection.status.code(), Some(2));
    assert!(rejection.stdout.is_empty());
    assert!(
        String::from_utf8(rejection.stderr)
            .unwrap()
            .contains("require an HTTPS address")
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn bearer_validation_does_not_echo_secrets_or_connect() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("https://{}", trap.local_addr().unwrap());
    let rejected = complete_with_open_stdin(&[&url, "--bearer-stdin"], b"Bearer private-canary\n");
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    let error = String::from_utf8(rejected.stderr).unwrap();
    assert!(error.contains("raw Bearer token"));
    assert!(!error.contains("private-canary"));
    for args in [
        vec!["--bearer-stdin", "--bearer-stdin"],
        vec!["--bearer-stdin", "private-canary"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
            .arg(&url)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("private-canary")
        );
    }
    let invalid_filter =
        complete_with_open_stdin(&[&url, "--bearer-stdin", "--status", "private-canary"], b"");
    assert_eq!(invalid_filter.status.code(), Some(2));
    assert!(invalid_filter.stdout.is_empty());
    assert!(
        !String::from_utf8(invalid_filter.stderr)
            .unwrap()
            .contains("private-canary")
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn help_and_invalid_arguments_work_without_a_network_request() {
    let help = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout).unwrap().contains("--json"));
    assert!(help.stderr.is_empty());
    let invalid = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args(["--unknown", "private-canary"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(
        !String::from_utf8(invalid.stderr)
            .unwrap()
            .contains("private-canary")
    );
}

#[test]
fn version_names_the_program_and_every_file_format() {
    let output = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "secure-my-website {}\nReport format: {}\nProject file format: {}\n",
            env!("CARGO_PKG_VERSION"),
            header_audit::scan::SCHEMA_VERSION,
            header_audit::project::PROJECT_SCHEMA_VERSION
        )
    );
}

#[test]
fn redirect_loops_report_a_safe_error_and_do_not_publish_partial_results() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("audit.json");
    let output = audited_response(
        &["--json"],
        Some(&path),
        "HTTP/1.1 302 Found\r\nLocation: #private-fragment\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("already requested in this audit"));
    assert!(!message.contains("private-"));
    assert!(!path.exists());
}

#[test]
fn status_filter_keeps_hidden_warnings_in_the_live_exit_code() {
    // A named server and the old filter header keep disclosure and outdated
    // headers from passing, so no check passes.
    let output = audited_response(
        &["--status", "pass"],
        None,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: fixture\r\nX-XSS-Protection: 1\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("In order - showing 0 of 20 checks."));
    assert!(!text.contains("Warnings in the full report: 0."));
    assert!(text.contains("Warnings in the full report:"));
    assert!(!text.contains("What to do:"));
    assert!(!text.contains("private-canary"));
}

#[test]
fn every_status_filters_saved_findings_in_priority_order_without_rewriting_the_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.json");
    let original = audited_output(&["--json"], None);
    assert_eq!(original.status.code(), Some(1));
    let mut report: serde_json::Value = report_of(&original.stdout);
    let findings = report["findings"].as_array_mut().unwrap();
    findings.reverse();
    for (finding, status) in findings.iter_mut().zip([
        "notApplicable",
        "pass",
        "review",
        "info",
        "warning",
        "pass",
        "notApplicable",
        "warning",
        "info",
        "review",
        "notApplicable",
        "notApplicable",
        "pass",
        "info",
        "review",
        "pass",
        "notApplicable",
        "info",
        "review",
        "info",
    ]) {
        finding["status"] = status.into();
    }
    assert_eq!(findings.len(), 20, "every finding gets a status above");
    let bytes = scan_bytes(&report);
    std::fs::write(&path, &bytes).unwrap();
    for (argument, recorded, label) in [
        ("pass", "pass", "In order"),
        ("warning", "warning", "To fix"),
        ("review", "review", "Worth a look"),
        ("info", "info", "Information"),
        ("not-applicable", "notApplicable", "Not applicable"),
    ] {
        let result = complete_with_open_stdin(
            &["--status", argument, "--report", path.to_str().unwrap()],
            b"",
        );
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stderr.is_empty());
        let text = String::from_utf8(result.stdout).unwrap();
        // Within a status the most serious result comes first, then the file order.
        let mut matching: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["status"] == recorded)
            .collect();
        matching.sort_by_key(|f| {
            std::cmp::Reverse(header_audit::render::weight(
                f["detailKey"].as_str().unwrap(),
            ))
        });
        let expected: Vec<_> = matching
            .iter()
            .map(|f| header_audit::text::english(f["titleKey"].as_str().unwrap()))
            .collect();
        // The checks come under the heading of their group, each title indented by
        // two spaces. A folded group holds several statuses, so each title names its own.
        let mark = header_audit::render::status_marks()
            .iter()
            .find(|mark| serde_json::to_value(mark.status).unwrap() == recorded)
            .unwrap();
        let (heading, suffix) = if mark.folded {
            (
                format!("Nothing to do ({})", expected.len()),
                format!("  ({} {label})", mark.text),
            )
        } else {
            (
                format!("{} {label} ({})", mark.text, expected.len()),
                String::new(),
            )
        };
        let lines: Vec<_> = text.lines().collect();
        let start = lines.iter().position(|line| *line == heading).unwrap() + 1;
        let end = lines
            .iter()
            .position(|line| *line == "Technical details")
            .unwrap();
        let rows: Vec<_> = lines[start..end]
            .iter()
            .filter_map(|line| line.strip_prefix("  "))
            .filter(|line| !line.starts_with(' '))
            .map(|line| line.strip_suffix(suffix.as_str()).unwrap())
            .collect();
        assert_eq!(rows, expected);
        assert!(text.starts_with("Saved report - read only."));
        assert!(text.contains(&format!(
            "showing {} of 20 checks. Warnings in the full report: 2.",
            rows.len()
        )));
        let asking = if asks_for_action(&recorded.into()) {
            rows.len()
        } else {
            0
        };
        assert_eq!(text.matches("What to do:").count(), asking);
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    for finding in report["findings"].as_array_mut().unwrap() {
        finding["status"] = "pass".into();
    }
    std::fs::write(&path, scan_bytes(&report)).unwrap();
    let empty = complete_with_open_stdin(
        &["--report", path.to_str().unwrap(), "--status", "warning"],
        b"",
    );
    assert_eq!(empty.status.code(), Some(0));
    assert!(
        String::from_utf8(empty.stdout)
            .unwrap()
            .contains("showing 0 of 20 checks. Warnings in the full report: 0.")
    );
}

fn audited_output(arguments: &[&str], path: Option<&std::path::Path>) -> std::process::Output {
    audited_response(
        arguments,
        path,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n",
    )
}

fn audited_response(
    arguments: &[&str],
    path: Option<&std::path::Path>,
    response: &'static str,
) -> std::process::Output {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    server.set_nonblocking(true).unwrap();
    let worker = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match server.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("The fixture did not receive a request: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            request.push(byte[0]);
            assert!(request.len() < 8192);
        }
        let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get "));
        assert!(!request.contains("\r\norigin:"));
        assert!(!request.contains("\r\naccess-control-request-"));
        stream.write_all(response.as_bytes()).unwrap();
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_secure-my-website"));
    command
        .arg(format!(
            "http://{address}/private-path?token=private-canary"
        ))
        .args(arguments);
    if let Some(path) = path {
        command.arg("--output").arg(path);
    }
    let output = command.output().unwrap();
    worker.join().unwrap();
    output
}

/// Answers one connection per response, in order, on a loopback port.
fn serve_in_order(responses: &'static [&'static str]) -> (String, std::thread::JoinHandle<()>) {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (address, worker)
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
fn non_success_context_survives_filtering_and_offline_viewing() {
    let notice = header_audit::text::english("app.statusNotice");
    let directory = tempfile::tempdir().unwrap();
    let saved_path = directory.path().join("unavailable.json");
    let unavailable =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";
    for (response, expected) in [
        (unavailable, true),
        ("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", true),
        ("HTTP/1.1 204 No Content\r\n\r\n", false),
        ("HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n", false),
    ] {
        let live = audited_response(&["--status", "pass"], None, response);
        assert_eq!(live.status.code(), Some(1));
        assert!(live.stderr.is_empty());
        assert_eq!(
            String::from_utf8(live.stdout).unwrap().contains(notice),
            expected
        );
    }
    let export = audited_response(&["--json"], Some(&saved_path), unavailable);
    assert_eq!(export.status.code(), Some(1));
    let saved = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg("--report")
        .arg(saved_path)
        .output()
        .unwrap();
    assert_eq!(saved.status.code(), Some(1));
    assert!(String::from_utf8(saved.stdout).unwrap().contains(notice));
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
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src 'unsafe-eval'\r\nContent-Security-Policy: script-src 'none'\r\nContent-Length: 0\r\n\r\n",
            "detail.cspMultiple",
            "guidance.cspMultiple",
            "Browsers apply all of them together",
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
            "HTTP/1.1 302 Found\r\nLocation: https://example.test/private-canary\r\nContent-Length: 0\r\n\r\n",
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

#[test]
fn markdown_stdout_and_file_exports_preserve_exit_codes_and_separate_channels() {
    let stdout = audited_output(&["--markdown", "--output", "-"], None);
    assert_eq!(stdout.status.code(), Some(1));
    assert!(stdout.stderr.is_empty());
    let text = String::from_utf8(stdout.stdout).unwrap();
    assert!(text.starts_with("# Security header report\n"));
    // The checks in groups, then the technical details.
    assert_eq!(
        text.lines()
            .filter(|l| l.starts_with("## "))
            .collect::<Vec<_>>(),
        ["## Checks", "## Technical details"]
    );
    assert!(!text.contains("private-canary"));
    let directory = tempfile::tempdir().unwrap();
    for format in ["--json", "--markdown"] {
        let path = directory.path().join(format);
        let saved = audited_output(&[format], Some(&path));
        assert_eq!(saved.status.code(), Some(1));
        assert!(saved.stdout.is_empty());
        assert_eq!(
            String::from_utf8(saved.stderr).unwrap().trim(),
            "Report saved."
        );
        let contents = std::fs::read(&path).unwrap();
        if format == "--json" {
            let json: serde_json::Value = report_of(&contents);
            assert_eq!(json["authentication"], "none");
            assert_eq!(
                json["findings"].as_array().unwrap().len(),
                header_audit::check_ids().len()
            );
        }
        let repeated = audited_output(&[format], Some(&path));
        assert_eq!(repeated.status.code(), Some(2));
        assert!(repeated.stdout.is_empty());
        assert!(
            String::from_utf8(repeated.stderr)
                .unwrap()
                .contains("already exists")
        );
        assert_eq!(std::fs::read(path).unwrap(), contents);
    }
}

#[test]
fn invalid_export_options_and_dry_run_do_not_make_requests_or_create_files() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!(
        "http://{}/secret?token=private-canary",
        trap.local_addr().unwrap()
    );
    for args in [
        vec!["--json", "--markdown"],
        vec!["--json", "--json"],
        vec!["--json", "--output"],
        vec!["--output", "report.json"],
        vec!["--json", "--output", "--markdown"],
        vec!["--json", "--dry-run"],
        vec!["--json", "--output", "a", "--output", "b"],
        vec!["--status"],
        vec!["--status", "private-canary"],
        vec!["--status", "review", "--status", "review"],
        vec!["--status", "warning", "--markdown"],
        vec!["--json", "--status", "info", "--output", "-"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
            .arg(&url)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("private-canary")
        );
    }
    let directory = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .arg(&url)
        .args(["--json", "--dry-run", "--output"])
        .arg(directory.path().join("report.json"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    assert!(result.stderr.is_empty());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("no requests sent and no files created"));
    assert!(!text.contains("private-canary"));
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    // Without a report format the preview describes text output.
    for args in [vec!["--dry-run"], vec!["--status", "pass", "--dry-run"]] {
        let (code, stdout, stderr) = cli(&[&[url.as_str()][..], &args].concat());
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
        assert!(stdout.contains(header_audit::text::english("cli.dryRunText")));
        assert!(!stdout.contains("private-canary"));
    }
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn json_audit_uses_stdout_and_reports_warnings_with_exit_one() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut b = [0; 4096];
        let _ = s.read(&mut b).unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let output = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args([&format!("http://{address}/?token=private-canary"), "--json"])
        .output()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let json: serde_json::Value = report_of(&output.stdout);
    assert_eq!(json["authentication"], "none");
    assert_eq!(
        json["findings"].as_array().unwrap().len(),
        header_audit::check_ids().len()
    );
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("private-canary")
    );
}

/// Whether a status from a JSON report asks for action, so its check says what to do.
fn asks_for_action(status: &serde_json::Value) -> bool {
    status == "warning" || status == "review"
}

/// How many checks of a JSON report say what to do in text and Markdown.
fn asking_count(report: &serde_json::Value) -> usize {
    let findings = report["findings"].as_array().unwrap();
    let count = findings
        .iter()
        .filter(|f| asks_for_action(&f["status"]))
        .count();
    assert!(count > 0, "a fixture without problems proves nothing here");
    count
}

/// A JSON report summed up as the overview of a scan counts it: the groups of its
/// result, problems first, with the statuses that need nothing counted together.
fn overview_counts(report: &serde_json::Value) -> String {
    let t = header_audit::text::english;
    let findings = report["findings"].as_array().unwrap();
    let groups: [(&str, &[&str], &str); 4] = [
        ("▲ ", &["warning"], "status.warning"),
        ("◆ ", &["review"], "status.review"),
        ("✓ ", &["pass"], "status.pass"),
        ("", &["info", "notApplicable"], "checks.folded"),
    ];
    groups
        .iter()
        .filter_map(|(glyph, statuses, label)| {
            let count = findings
                .iter()
                .filter(|f| statuses.iter().any(|status| f["status"] == *status))
                .count();
            (count > 0).then(|| format!("{glyph}{count} {}", t(label)))
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn report_of(bytes: &[u8]) -> serde_json::Value {
    let mut scan: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(scan["schemaVersion"], 3);
    assert_eq!(scan["entries"].as_array().map(Vec::len), Some(1));
    scan["entries"][0]["report"].take()
}

/// Report JSON as the only entry of a saved scan of its origin.
fn scan_bytes(report: &serde_json::Value) -> Vec<u8> {
    let origin = report["origin"].as_str().unwrap_or_default();
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 3,
        "authentication": report["authentication"],
        "entries": [{"address": format!("{origin}/"), "report": report}],
    }))
    .unwrap()
}

const SCAN_PAGE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Answers one connection per response, in order, and returns each request line.
fn serve_recording(
    responses: &'static [&'static str],
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for response in responses {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            lines.push(request.lines().next().unwrap().to_owned());
            stream.write_all(response.as_bytes()).unwrap();
        }
        lines
    });
    (address, worker)
}

/// An HTTP address on a loopback port that refuses connections.
fn refused_address() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/down", listener.local_addr().unwrap());
    drop(listener);
    address
}

fn cli(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn several_addresses_share_one_report_and_a_failed_one_makes_it_incomplete() {
    let t = header_audit::text::english;
    static PAGES: [&str; 8] = [SCAN_PAGE; 8];
    let (server, worker) = serve_recording(&PAGES);
    let down = refused_address();
    let first = format!("{server}/");
    let login = format!("{server}/login?session=private-canary");
    let args = [first.as_str(), down.as_str(), login.as_str()];
    let directory = tempfile::tempdir().unwrap();

    // JSON: every address in list order, the failed one with its reason.
    let (code, stdout, stderr) = cli(&[&args[..], &["--json"]].concat());
    assert_eq!(code, Some(3), "{stderr}");
    assert!(!stdout.contains("private-canary") && !stderr.contains("private-canary"));
    let scan: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let entries = scan["entries"].as_array().unwrap();
    let addresses: Vec<_> = entries
        .iter()
        .map(|e| e["address"].as_str().unwrap())
        .collect();
    assert_eq!(
        addresses,
        [first.clone(), down.clone(), format!("{server}/login")]
    );
    assert!(entries[0]["report"].is_object() && entries[2]["report"].is_object());
    assert_eq!(
        entries[1],
        serde_json::json!({"address": down, "failure": {"key": "error.connection"}})
    );
    // Progress goes to stderr, one line per address, without the query.
    for (position, address) in [(1, &first), (2, &down), (3, &format!("{server}/login"))] {
        let line = t("cli.progress")
            .replace("{position}", &position.to_string())
            .replace("{total}", "3")
            .replace("{address}", address);
        assert!(stderr.contains(&line), "{stderr}");
    }

    // Text: a heading for each address, the reason for the failed one and a summary.
    let (code, stdout, _) = cli(&args);
    assert_eq!(code, Some(3));
    for text in [
        "Address 1 of 3",
        "Address 3 of 3",
        t("scan.notChecked"),
        t("error.connection"),
        t("scan.title"),
        "Addresses: 3 · checked: 2 · not checked: 1",
        t("scan.incompleteTitle"),
    ] {
        assert!(stdout.contains(text), "{text}\n{stdout}");
    }

    // Markdown and HTML: a summary table, then a section for each address.
    let page = directory.path().join("scan.html");
    let (code, _, _) = cli(&[&args[..], &["--html", "--output", page.to_str().unwrap()]].concat());
    assert_eq!(code, Some(3));
    let html = std::fs::read_to_string(&page).unwrap();
    assert!(html.contains("<a href=\"#address-3\">"));
    assert!(html.contains("id=\"address-3-check-csp\""));
    assert!(!html.contains("id=\"check-csp\""));
    let (code, markdown, _) = cli(&[&args[..], &["--markdown"]].concat());
    assert_eq!(code, Some(3));
    assert!(markdown.contains("## Address 2 of 3"));
    assert!(markdown.contains("### Checks"));
    assert!(markdown.contains(&format!("| 2 | `{down}` | ▲ Not checked |")));
    // The overview counts the same groups as the result of each address.
    let counts = overview_counts(&entries[0]["report"]);
    assert!(counts.contains(" · "), "{counts}");
    assert!(
        markdown.contains(&format!("| 1 | `{first}` | {counts} |")),
        "{counts}\n{markdown}"
    );

    // The two reachable addresses were requested four times, in list order.
    let requested = worker.join().unwrap();
    assert_eq!(requested.len(), 8);
    for pair in requested.chunks(2) {
        assert_eq!(
            pair,
            [
                "GET / HTTP/1.1",
                "GET /login?session=private-canary HTTP/1.1"
            ]
        );
    }
}

#[test]
fn an_address_list_file_names_the_line_at_fault_before_any_request() {
    let t = header_audit::text::english;
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let host = trap.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let list = directory.path().join("private-list.txt");
    let output = directory.path().join("report.json");
    let list_arg = list.to_str().unwrap();
    let output_arg = output.to_str().unwrap();
    let error_line = |line: usize, key: &str| {
        t("cli.lineError")
            .replace("{line}", &line.to_string())
            .replace("{message}", t(key))
    };
    for (contents, expected) in [
        (
            format!(
                "# pages\n\nhttps://{host}/a\n  https://{host}/b?x=1  \nhttps://{host}/a#again\n"
            ),
            error_line(5, "error.addressRepeated"),
        ),
        (
            format!("https://{host}/a\r\n\r\nftp://{host}/b\r\n"),
            error_line(3, "error.invalidUrl"),
        ),
        (
            "# nothing yet\n\n".to_owned(),
            t("error.addressListEmpty").to_owned(),
        ),
        (
            (0..=20).map(|n| format!("https://{host}/{n}\n")).collect(),
            t("error.addressListLimit").to_owned(),
        ),
    ] {
        std::fs::write(&list, contents).unwrap();
        let (code, stdout, stderr) = cli(&["--url-list", list_arg, "--json"]);
        assert_eq!((code, stdout.as_str()), (Some(2), ""));
        assert_eq!(stderr.trim_end(), expected);
    }
    // The plan lists the addresses as the report will name them.
    std::fs::write(
        &list,
        format!("\u{feff}https://{host}/a\n# skip\nhttps://{host}/b?x=1\n"),
    )
    .unwrap();
    let (code, stdout, _) = cli(&[
        "--url-list",
        list_arg,
        "--json",
        "--output",
        output_arg,
        "--dry-run",
    ]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains(&format!(
            "Addresses (2):\n  1. https://{host}/a\n  2. https://{host}/b\n"
        )),
        "{stdout}"
    );
    assert!(!stdout.contains("x=1"));
    // Addresses come from the arguments or from a file, never both.
    let (code, _, stderr) = cli(&[&format!("https://{host}/c"), "--url-list", list_arg]);
    assert_eq!((code, stderr.trim_end()), (Some(2), t("error.arguments")));
    let (code, _, stderr) = cli(&["--url-list", list_arg, "--url-list", list_arg]);
    assert_eq!((code, stderr.trim_end()), (Some(2), t("error.arguments")));
    let (code, _, stderr) = cli(&[
        "--url-list",
        directory.path().join("missing").to_str().unwrap(),
    ]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.addressListRead"))
    );
    // Positional addresses are counted from one.
    let (code, _, stderr) = cli(&[&format!("https://{host}/a"), "not a url"]);
    assert_eq!(
        (code, stderr.trim_end().to_owned()),
        (
            Some(2),
            t("cli.addressError")
                .replace("{position}", "2")
                .replace("{message}", t("error.invalidUrl"))
        )
    );
    // A token never goes to a second origin, and stdin is not read.
    let output = complete_with_open_stdin(
        &[
            &format!("https://{host}/a"),
            &format!("https://localhost:{}/b", host.port()),
            "--bearer-stdin",
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim_end(),
        t("cli.addressError")
            .replace("{position}", "2")
            .replace("{message}", t("error.bearerOneOrigin"))
    );
    assert!(!std::path::Path::new(output_arg).exists());
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_baseline_of_several_addresses_matches_each_address() {
    let t = header_audit::text::english;
    static PAGES: [&str; 5] = [SCAN_PAGE; 5];
    let (server, worker) = serve_recording(&PAGES);
    let directory = tempfile::tempdir().unwrap();
    let baseline = directory.path().join("baseline.json");
    let current = directory.path().join("current.json");
    let (a, b, c) = (
        format!("{server}/a"),
        format!("{server}/b"),
        format!("{server}/c"),
    );
    // Plain HTTP warns, so the baseline itself exits with 1.
    let (code, _, _) = cli(&[&a, &b, "--json", "--output", baseline.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    // A new address brings warnings the baseline never had for it.
    let (code, stdout, _) = cli(&[&a, &b, &c, "--baseline", baseline.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains(&format!(
        "{}: {}",
        t("compare.baseline"),
        t("compare.notListed")
    )));
    assert!(stdout.contains(&c));
    assert!(!stdout.contains(&t("compare.newWarnings").replace("{count}", "0")));
    // An address without a report makes the gate incomplete, whatever the warnings.
    let down = refused_address();
    let (code, _, _) = cli(&[
        &a,
        &down,
        "--json",
        "--output",
        current.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(3));
    let (code, stdout, _) = cli(&[
        "--report",
        current.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(3));
    assert!(stdout.contains(&format!(
        "{}: {}",
        t("compare.baseline"),
        t("compare.notListed")
    )));
    assert!(stdout.contains(t("error.connection")));
    // Viewing the incomplete file alone gives the same exit code, and comparing two files 0.
    let (code, stdout, _) = cli(&["--report", current.to_str().unwrap()]);
    assert_eq!(code, Some(3));
    assert!(stdout.contains(t("import.notice")) && stdout.contains(t("scan.incompleteTitle")));
    let (code, _, _) = cli(&[
        "--report",
        current.to_str().unwrap(),
        "--compare",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(worker.join().unwrap().len(), 5);
}

#[test]
fn accepted_warnings_of_a_project_keep_the_gate_open_until_their_last_day() {
    use serde_json::{Value, json};
    let t = header_audit::text::english;
    const PLAIN: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const REJECTED_COOKIE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: __Host-sid=private-canary; Secure; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    static RESPONSES: [&str; 5] = [PLAIN, PLAIN, PLAIN, REJECTED_COOKIE, REJECTED_COOKIE];
    let (server, worker) = serve_in_order(&RESPONSES);
    let page = format!("{server}/");
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    let (baseline, project, cookie) = (
        path("baseline.json"),
        path("shop.json"),
        path("cookie.json"),
    );
    let warnings = |bytes: &[u8]| -> Vec<(String, String)> {
        report_of(bytes)["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["status"] == "warning")
            .map(|finding| {
                let text = |name: &str| finding[name].as_str().unwrap().to_owned();
                (text("id"), text("detailKey"))
            })
            .collect()
    };
    let accept = |found: &[(String, String)], last_day: &str| -> Vec<Value> {
        found
            .iter()
            .map(|(check, detail)| {
                json!({"check": check, "detail": detail, "address": page, "reason": "Known.", "lastDay": last_day})
            })
            .collect()
    };
    let write_project = |accepted: Vec<Value>| {
        let file = json!({"schemaVersion": 1, "addresses": [page], "acceptedWarnings": accepted});
        std::fs::write(&project, serde_json::to_vec(&file).unwrap()).unwrap();
    };

    let (code, _, _) = cli(&[&page, "--json", "--output", &baseline]);
    assert_eq!(code, Some(1));
    let known = warnings(&std::fs::read(&baseline).unwrap());
    assert!(known.len() > 1, "{known:?}");
    let count = known.len().to_string();

    // Every warning accepted: exit 0, each says so, and one more that matches nothing
    // is named as possibly not needed any more.
    let mut accepted = accept(&known, "9999-12-31");
    let unused = json!({"check": "hsts", "detail": known[0].1, "reason": "Old."});
    accepted.push(unused.clone());
    write_project(accepted);
    let (code, stdout, stderr) = cli(&["--project", &project]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(
        stdout
            .matches(&format!("|  {}\n", t("accepted.tag")))
            .count(),
        known.len()
    );
    assert_eq!(
        stdout
            .matches(&t("accepted.through").replace("{lastDay}", "9999-12-31"))
            .count(),
        known.len()
    );
    assert!(
        stdout.contains(
            &t("accepted.summary")
                .replace("{accepted}", &count)
                .replace("{warnings}", &count)
        )
    );
    // With every warning accepted, the answer suggests none to start with and says why.
    assert!(!stdout.contains(t("summary.startWith")), "{stdout}");
    assert!(
        stdout.contains(
            &t("accepted.pageSummary")
                .replace("{accepted}", &count)
                .replace("{warnings}", &count)
        ),
        "{stdout}"
    );
    let position = (known.len() + 1).to_string();
    assert!(
        stdout.contains(&format!(
            "Accepted warning {position} ({}, {})",
            t("check.hsts"),
            t("accepted.everyAddress")
        )),
        "{stdout}"
    );

    // After its last day an accepted warning no longer keeps the gate open. The report
    // file is unchanged evidence, and stderr says why the exit code is what it is.
    let mut accepted = accept(&known, "9999-12-31");
    accepted[0]["lastDay"] = json!("2000-01-01");
    write_project(accepted);
    let (code, stdout, stderr) = cli(&["--project", &project, "--json"]);
    assert_eq!(code, Some(1), "{stderr}");
    let report = stdout.into_bytes();
    assert_eq!(warnings(&report), known);
    let fewer = (known.len() - 1).to_string();
    assert!(
        stderr.contains(
            &t("accepted.summary")
                .replace("{accepted}", &fewer)
                .replace("{warnings}", &count)
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("had its last day on 2000-01-01"),
        "{stderr}"
    );
    let (code, stdout, _) = cli(&["--project", &project, "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(&t("cli.dryRunAccepted").replace("{count}", &count)));
    assert!(stdout.contains(&t("cli.dryRunAcceptedEnded").replace("{count}", "1")));

    // Against a baseline, a new warning the project accepts does not fail the gate.
    write_project(accept(&known, "9999-12-31"));
    let (code, _, stderr) = cli(&["--project", &project, "--json", "--output", &cookie]);
    assert_eq!(code, Some(1), "{stderr}");
    let all = warnings(&std::fs::read(&cookie).unwrap());
    let new: Vec<_> = all
        .iter()
        .filter(|warning| !known.contains(warning))
        .cloned()
        .collect();
    assert_eq!(new.len(), 1, "{all:?}");
    write_project(accept(&all, "9999-12-31"));
    let (code, stdout, stderr) = cli(&["--project", &project, "--baseline", &baseline]);
    worker.join().unwrap();
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!("|  {}", t("compare.newWarningAccepted"))),
        "{stdout}"
    );
    assert!(stdout.contains(&t("compare.newWarnings").replace("{count}", "1")));
    assert!(stdout.contains(&t("compare.acceptedNew").replace("{count}", "1")));
    assert!(!stdout.contains("private-canary"));
}

#[test]
fn a_project_file_saves_and_runs_the_same_scan_and_names_its_problems() {
    let t = header_audit::text::english;
    static PAGES: [&str; 2] = [SCAN_PAGE; 2];
    let (server, worker) = serve_recording(&PAGES);
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("shop.json");
    let project_arg = project.to_str().unwrap();
    let first = format!("{server}/");
    let search = format!("{server}/search?q=kept#dropped");

    // Saving sends nothing, reads no token and keeps each URL as it will be requested.
    let (code, stdout, stderr) = cli(&[&first, &search, "--save-project", project_arg]);
    assert_eq!(
        (code, stdout.as_str(), stderr.trim_end()),
        (Some(0), "", t("cli.projectSaved"))
    );
    let saved = std::fs::read_to_string(&project).unwrap();
    assert_eq!(
        saved,
        format!(
            "{{\n  \"schemaVersion\": 1,\n  \"addresses\": [\n    \"{first}\",\n    \"{server}/search?q=kept\"\n  ],\n  \"authentication\": \"none\",\n  \"probeHttp3\": false,\n  \"acceptedWarnings\": []\n}}\n"
        )
    );
    let (code, _, stderr) = cli(&[&first, "--save-project", project_arg]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.projectExists"))
    );
    assert_eq!(std::fs::read_to_string(&project).unwrap(), saved);

    // The preview checks the project without a request.
    let (code, stdout, _) = cli(&["--project", project_arg, "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains(&format!(
            "Addresses (2):\n  1. {first}\n  2. {server}/search\n"
        )),
        "{stdout}"
    );
    assert!(stdout.contains("Project file (escaped)") && stdout.contains(t("cli.dryRunText")));

    // Running it requests the saved URLs, query included, in order.
    let (code, report, stderr) = cli(&["--project", project_arg, "--json"]);
    assert!(matches!(code, Some(0 | 1)), "{stderr}");
    let scan: serde_json::Value = serde_json::from_str(&report).unwrap();
    let addresses: Vec<_> = scan["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["address"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(addresses, [first.clone(), format!("{server}/search")]);
    assert_eq!(
        worker.join().unwrap(),
        ["GET / HTTP/1.1", "GET /search?q=kept HTTP/1.1"]
    );

    // A report and a project each say what the other file is.
    let report_path = directory.path().join("report.json");
    std::fs::write(&report_path, &report).unwrap();
    let (code, _, stderr) = cli(&["--project", report_path.to_str().unwrap()]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.projectIsReport"))
    );
    let (code, _, stderr) = cli(&["--report", project_arg]);
    assert_eq!(
        (code, stderr.trim_end()),
        (Some(2), t("error.importIsProject"))
    );

    // Problems name the setting, the line or the address, before any request.
    let broken = directory.path().join("broken.json");
    let broken_arg = broken.to_str().unwrap();
    let address_error = |position: &str, key: &str| {
        t("project.addressError")
            .replace("{position}", position)
            .replace("{message}", t(key))
    };
    for (contents, extra, expected) in [
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/"],"probeHTTP3":true}"#,
            None,
            t("error.projectUnknown").replace("{setting}", "probeHTTP3"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/","ftp://a.test/"]}"#,
            None,
            address_error("2", "error.invalidUrl"),
        ),
        (
            "{\n  \"schemaVersion\": 1,\n  \"addresses\": [\"a.test\"],,\n}",
            None,
            t("error.projectSyntax").replace("{line}", "3"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/"]}"#,
            Some("--bearer-stdin"),
            t("error.projectNoToken").to_owned(),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/"],"authentication":"bearer"}"#,
            None,
            t("error.projectToken").to_owned(),
        ),
    ] {
        std::fs::write(&broken, contents).unwrap();
        let mut args = vec!["--project", broken_arg, "--json"];
        args.extend(extra);
        let (code, stdout, stderr) = cli(&args);
        assert_eq!((code, stdout.as_str()), (Some(2), ""), "{contents}");
        assert_eq!(stderr.trim_end(), expected);
    }

    // A project is the only source of its addresses and settings.
    let other = directory.path().join("other.json");
    for args in [
        vec!["--project", project_arg, "https://a.test/"],
        vec!["--project", project_arg, "--probe-http3"],
        vec!["--project", project_arg, "--url-list", project_arg],
        vec![
            "--project",
            project_arg,
            "--save-project",
            other.to_str().unwrap(),
        ],
        vec![
            "https://a.test/",
            "--save-project",
            other.to_str().unwrap(),
            "--json",
        ],
        vec![
            "https://a.test/",
            "--save-project",
            other.to_str().unwrap(),
            "--dry-run",
        ],
        vec!["--report", project_arg, "--project", project_arg],
        vec!["--project", "--json"],
        // Looking for exposed files is turned on for each run and never saved.
        vec![
            "https://a.test/",
            "--exposed-files",
            "--save-project",
            other.to_str().unwrap(),
        ],
        vec!["--report", project_arg, "--exposed-files"],
    ] {
        let (code, _, stderr) = cli(&args);
        assert_eq!(
            (code, stderr.trim_end()),
            (Some(2), t("error.arguments")),
            "{args:?}"
        );
    }
    assert!(!other.exists());
}

#[test]
fn exposed_files_are_asked_only_when_turned_on_and_their_contents_are_not_kept() {
    use header_audit::exposed_files::{FILES, FileKind, MISSING_PAGE};
    let t = header_audit::text::english;
    // The page that does not exist first, then the files.
    let paths: Vec<_> = std::iter::once(MISSING_PAGE)
        .chain(FILES.iter().map(|file| file.path))
        .collect();
    let (code, stdout, _) = cli(&["https://a.test/", "--exposed-files", "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains(&t("exposedFiles.dryRun").replace("{paths}", &paths.join(", "))),
        "{stdout}"
    );
    assert!(
        stdout.contains(&t("exposedFiles.dryRunListings").replace("{count}", "5")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&t("exposedFiles.dryRunSourceMaps").replace("{count}", "5")),
        "{stdout}"
    );
    // Also allowed with a project, which never saves it.
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("scan.json");
    std::fs::write(
        &project,
        r#"{"schemaVersion":1,"addresses":["https://a.test/"],"authentication":"none"}"#,
    )
    .unwrap();
    let (code, stdout, _) = cli(&[
        "--project",
        project.to_str().unwrap(),
        "--exposed-files",
        "--dry-run",
    ]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(&paths.join(", ")), "{stdout}");

    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    // A debug page is usually a 404, so its body is read too.
    let rails = "<title>Action Controller: Exception caught</title>";
    let debug_page = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rails}",
        rails.len()
    );
    let (address, worker) = serve_site(move |_| {
        let mut responses = vec![http_ok("text/html", "<p>shop</p>"), debug_page];
        responses.extend(FILES.iter().map(|file| match file.kind {
            FileKind::GitHead => http_ok("text/plain", "ref: refs/heads/main\n"),
            _ => not_found.to_owned(),
        }));
        responses
    });
    let (code, stdout, stderr) = cli(&[&format!("{address}/"), "--exposed-files", "--json"]);
    assert_eq!(code, Some(1), "{stderr}");
    let expected: Vec<_> = std::iter::once("GET / HTTP/1.1".to_owned())
        .chain(paths.iter().map(|path| format!("GET {path} HTTP/1.1")))
        .collect();
    assert_eq!(worker.join().unwrap(), expected);
    // A line on stderr says the list started and how many requests it can send.
    let started = t("cli.progressExposedFiles")
        .replace("{place}", &address)
        .replace("{total}", &(FILES.len() + 1).to_string());
    assert!(stderr.contains(&started), "{stderr}");
    assert!(!stdout.contains("refs/heads") && !stdout.contains("Action Controller"));
    let report = report_of(stdout.as_bytes());
    let files = &report["settings"]["exposedFiles"];
    assert_eq!(files["origin"], address.as_str());
    assert_eq!(
        files["missingPage"],
        serde_json::json!({"status": 404, "result": {"kind": "debug", "page": "rails"}})
    );
    let head = files["answers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|answer| answer["path"] == "/.git/HEAD")
        .unwrap();
    assert_eq!(head["result"]["kind"], "found");
    assert_eq!(files["answers"].as_array().map(Vec::len), Some(FILES.len()));
    let finding = |report: &serde_json::Value| {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == "exposedfiles")
            .cloned()
            .unwrap()
    };
    assert_eq!(
        finding(&report)["detailKey"],
        "detail.exposedFilesRepository"
    );

    // Without the option nothing is asked and the result says it was off.
    let (address, worker) = serve_site(|_| vec![http_ok("text/html", "<p>shop</p>")]);
    let (_, stdout, _) = cli(&[&format!("{address}/"), "--json"]);
    assert_eq!(worker.join().unwrap(), ["GET / HTTP/1.1"]);
    let report = report_of(stdout.as_bytes());
    assert!(report["settings"].get("exposedFiles").is_none());
    assert_eq!(finding(&report)["detailKey"], "detail.exposedFilesOff");
}

#[test]
fn paths_from_a_file_are_read_before_any_request_and_asked_after_the_list() {
    use header_audit::exposed_files::{FILES, MISSING_PAGE};
    let t = header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("paths.txt");
    std::fs::write(&file, "# backups\n/backup-2024.zip\n/old site/\n").unwrap();
    let file_arg = file.to_str().unwrap();
    // The option turns the files on, and the dry run names the paths as sent.
    let (code, stdout, _) = cli(&[
        "https://a.test/",
        "--exposed-files-from",
        file_arg,
        "--dry-run",
    ]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(MISSING_PAGE), "{stdout}");
    assert!(
        stdout.contains(
            &t("exposedFiles.dryRunOwn").replace("{paths}", "/backup-2024.zip, /old%20site/")
        ),
        "{stdout}"
    );
    // A wrong line is named, and nothing is sent.
    let wrong = directory.path().join("wrong.txt");
    std::fs::write(&wrong, "/backup-2024.zip\n/.env\n").unwrap();
    let (code, stdout, stderr) = cli(&[
        "https://a.test/",
        "--exposed-files-from",
        wrong.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert_eq!(
        stderr.trim_end(),
        t("error.ownPathsListed").replace("{line}", "2")
    );
    // Refused wherever --exposed-files is, and given once.
    let project = directory.path().join("project.json");
    for args in [
        vec!["--report", file_arg, "--exposed-files-from", file_arg],
        vec![
            "https://a.test/",
            "--exposed-files-from",
            file_arg,
            "--save-project",
            project.to_str().unwrap(),
        ],
        vec![
            "https://a.test/",
            "--exposed-files-from",
            file_arg,
            "--exposed-files-from",
            file_arg,
        ],
    ] {
        let (code, _, stderr) = cli(&args);
        assert_eq!(
            (code, stderr.trim_end()),
            (Some(2), t("error.arguments")),
            "{args:?}"
        );
    }
    assert!(!project.exists());

    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (address, worker) = serve_site(move |_| {
        let mut responses = vec![http_ok("text/html", "<p>shop</p>")];
        responses.extend((0..=FILES.len()).map(|_| not_found.to_owned()));
        responses.push(http_ok("application/zip", "PK"));
        responses.push(not_found.to_owned());
        responses
    });
    let (_, stdout, stderr) = cli(&[
        &format!("{address}/"),
        "--exposed-files-from",
        file_arg,
        "--json",
    ]);
    let expected: Vec<_> = ["/", MISSING_PAGE]
        .into_iter()
        .chain(FILES.iter().map(|file| file.path))
        .chain(["/backup-2024.zip", "/old%20site/"])
        .map(|path| format!("GET {path} HTTP/1.1"))
        .collect();
    assert_eq!(worker.join().unwrap(), expected, "{stderr}");
    assert!(!stdout.contains("PK"));
    let report = report_of(stdout.as_bytes());
    let files = &report["settings"]["exposedFiles"];
    assert_eq!(
        files["ownPaths"],
        serde_json::json!(["/backup-2024.zip", "/old%20site/"])
    );
    assert_eq!(files["answers"][FILES.len()]["result"]["kind"], "found");
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "exposedfiles")
        .cloned()
        .unwrap();
    assert_eq!(finding["detailKey"], "detail.exposedFilesOwn");
    assert_eq!(finding["status"], "review");
}

#[test]
fn the_folders_and_the_source_maps_of_the_page_are_asked_after_the_files() {
    use header_audit::exposed_files::{FILES, MISSING_PAGE};
    // Scripts are chosen before images, each folder once, and a file of another
    // site or of the root has no folder to ask. Then the map of each script.
    let page = r#"<img src="/uploads/2026/a.png"><script src="/assets/app.js"></script>
        <script src="/assets/vendor.js"></script><img src="https://cdn.test/x/b.png">
        <link rel="icon" href="/favicon.ico">"#;
    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (address, worker) = serve_site(move |_| {
        let mut responses = vec![http_ok("text/html", page)];
        responses.extend((0..=FILES.len()).map(|_| not_found.to_owned()));
        responses.push(not_found.to_owned());
        responses.push(http_ok(
            "text/html",
            "<html><head><title>Index of /uploads/2026/</title></head>",
        ));
        responses.push(http_ok(
            "application/json",
            r#"{"version":3,"file":"app.js","sources":["../src/app.ts"],"mappings":"AAAA"}"#,
        ));
        responses.push(not_found.to_owned());
        responses
    });
    let (_, stdout, stderr) = cli(&[&format!("{address}/"), "--exposed-files", "--json"]);
    let expected: Vec<_> = ["/", MISSING_PAGE]
        .into_iter()
        .chain(FILES.iter().map(|file| file.path))
        .chain([
            "/assets/",
            "/uploads/2026/",
            "/assets/app.js.map",
            "/assets/vendor.js.map",
        ])
        .map(|path| format!("GET {path} HTTP/1.1"))
        .collect();
    assert_eq!(worker.join().unwrap(), expected, "{stderr}");
    assert!(
        stderr
            .contains(&header_audit::text::english("cli.progressListings").replace("{total}", "2")),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            &header_audit::text::english("cli.progressSourceMaps").replace("{total}", "2")
        ),
        "{stderr}"
    );
    let report = report_of(stdout.as_bytes());
    assert_eq!(
        report["settings"]["exposedFiles"]["listings"],
        serde_json::json!({
            "kind": "asked",
            "paths": [
                {"path": "/assets/", "status": 404, "result": {"kind": "notFound"}},
                {"path": "/uploads/2026/", "status": 200, "result": {"kind": "found"}}
            ],
            "more": false
        })
    );
    assert_eq!(
        report["settings"]["exposedFiles"]["sourceMaps"],
        serde_json::json!({
            "kind": "asked",
            "paths": [
                {"path": "/assets/app.js.map", "status": 200, "result": {"kind": "found"}},
                {"path": "/assets/vendor.js.map", "status": 404, "result": {"kind": "notFound"}}
            ],
            "more": false
        })
    );
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "exposedfiles")
        .cloned()
        .unwrap();
    // A folder that lists its files comes before a source map.
    assert_eq!(finding["detailKey"], "detail.exposedFilesListing");
    assert_eq!(finding["status"], "review");
}

/// Serves one response per connection, in order, from responses built once the
/// loopback address is known. Returns the request lines received.
fn serve_site(
    build: impl FnOnce(&str) -> Vec<String>,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    let responses = build(&address);
    let worker = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for response in responses {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            lines.push(request.lines().next().unwrap_or_default().to_owned());
            stream.write_all(response.as_bytes()).unwrap();
        }
        lines
    });
    (address, worker)
}

fn http_ok(content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn a_sitemap_search_checks_the_suggested_pages_of_the_site() {
    let t = header_audit::text::english;
    let (address, worker) = serve_site(|address| {
        let sitemap = format!(
            "<urlset><url><loc>{address}/</loc></url><url><loc>{address}/blog</loc></url><url><loc>https://elsewhere.test/</loc></url></urlset>"
        );
        vec![
            http_ok("text/plain", "User-agent: *\nSitemap: /sitemap.xml\n"),
            http_ok("application/xml", &sitemap),
            http_ok("text/html", ""),
            http_ok("text/html", ""),
        ]
    });
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("found.json");
    let (code, stdout, stderr) = cli(&[
        "--sitemap",
        &address,
        "--json",
        "--output",
        saved.to_str().unwrap(),
    ]);
    assert_eq!(
        worker.join().unwrap(),
        [
            "GET /robots.txt HTTP/1.1",
            "GET /sitemap.xml HTTP/1.1",
            "GET / HTTP/1.1",
            "GET /blog HTTP/1.1",
        ]
    );
    // Plain HTTP pages have warnings.
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains("Pages found: 2. Sections: 2. Suggested for the scan: 2."));
    assert!(stderr.contains(&t("pages.noteOtherSite").replace("{count}", "1")));
    assert!(stderr.contains(&t("cli.pagesChecking").replace("{count}", "2")));
    let scan: serde_json::Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    let addresses: Vec<&str> = scan["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["address"].as_str().unwrap())
        .collect();
    assert_eq!(
        addresses,
        [format!("{address}/"), format!("{address}/blog")]
    );
}

#[test]
fn pages_from_a_file_are_suggested_saved_and_read_back_without_requests() {
    let t = header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let csv = directory.path().join("pages.csv");
    std::fs::write(
        &csv,
        "Title;URL\nHome;https://shop.test/\nBlog;https://shop.test/blog\nPost;https://shop.test/blog/a\nPost;https://shop.test/blog/b\n",
    )
    .unwrap();
    let csv_arg = csv.to_str().unwrap();
    // A dry run reads the file and shows the plan for the suggested pages.
    let (code, stdout, stderr) = cli(&["--pages-from", csv_arg, "--dry-run"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("Addresses (3):"));
    assert!(stdout.contains("https://shop.test/blog/a"));
    assert!(!stdout.contains("https://shop.test/blog/b"));
    assert!(
        stderr.contains(
            &t("pages.noteColumnNamed")
                .replace("{number}", "2")
                .replace("{name}", "URL")
        )
    );
    // The saved list has every page and checks only the suggested ones.
    let list = directory.path().join("pages.txt");
    let list_arg = list.to_str().unwrap();
    let (code, stdout, stderr) = cli(&["--pages-from", csv_arg, "--save-url-list", list_arg]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains(&t("cli.pagesSaved").replace("{count}", "3")));
    let text = std::fs::read_to_string(&list).unwrap();
    assert!(text.contains("\n# https://shop.test/blog/b\n"));
    let (code, stdout, _) = cli(&["--url-list", list_arg, "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("Addresses (3):"));
    // An existing list is never replaced.
    let (code, _, stderr) = cli(&["--pages-from", csv_arg, "--save-url-list", list_arg]);
    assert_eq!(code, Some(2));
    assert!(
        stderr.trim_end().ends_with(t("pages.listExists")),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&list).unwrap(), text);
    // A file without addresses says why and checks nothing.
    let empty = directory.path().join("empty.txt");
    std::fs::write(&empty, "# nothing here\nnot a host\n").unwrap();
    let (code, _, stderr) = cli(&["--pages-from", empty.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains(t("pages.noPages")));
    assert!(stderr.contains(&t("pages.noteInvalid").replace("{count}", "1")));
}

#[test]
fn a_sitemap_dry_run_sends_nothing_and_page_options_combine_only_as_documented() {
    let t = header_audit::text::english;
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let site = format!("http://{}/", trap.local_addr().unwrap());
    let (code, stdout, _) = cli(&["--sitemap", &site, "--dry-run"]);
    assert_eq!(code, Some(0));
    assert_eq!(
        stdout.trim_end(),
        t("cli.dryRunSitemap").replace("{address}", &site)
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("pages.txt");
    std::fs::write(&file, "https://shop.test/\n").unwrap();
    let file_arg = file.to_str().unwrap();
    let out = directory.path().join("out.txt");
    let out_arg = out.to_str().unwrap();
    for args in [
        vec!["--sitemap", &site, "--pages-from", file_arg],
        vec!["--sitemap", &site, "https://shop.test/"],
        vec!["--pages-from", file_arg, "--url-list", file_arg],
        vec!["--pages-from", file_arg, "--project", file_arg],
        vec!["--report", file_arg, "--pages-from", file_arg],
        vec!["--save-url-list", out_arg, "https://shop.test/"],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--json",
        ],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--dry-run",
        ],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--bearer-stdin",
        ],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--save-project",
            out_arg,
        ],
        vec!["--sitemap"],
        vec!["--sitemap", "--dry-run"],
        vec!["--sitemap", &site, "--sitemap", &site],
    ] {
        let (code, _, stderr) = cli(&args);
        assert_eq!(
            (code, stderr.trim_end()),
            (Some(2), t("error.arguments")),
            "{args:?}"
        );
    }
    assert!(!out.exists());
}
