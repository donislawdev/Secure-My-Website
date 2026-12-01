use super::*;
use crate::scan::MAX_SCAN_ADDRESSES;

fn project(inputs: &[&str], bearer: bool, probe_http3: bool) -> ScanProject {
    ScanProject::new(ScanPlan::new(inputs, bearer).unwrap(), probe_http3)
}

fn error(text: &str) -> ProjectError {
    parse_project(text.as_bytes()).unwrap_err()
}

#[test]
fn a_project_is_written_in_one_canonical_form_and_reads_back_the_same() {
    let saved = project(
        &[
            "Shop.Example.test/search?q=shoes#results",
            "http://shop.example.test:8080/a",
        ],
        false,
        true,
    );
    let bytes = render_project(&saved).unwrap();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        "{\n  \"schemaVersion\": 1,\n  \"addresses\": [\n    \"https://shop.example.test/search?q=shoes\",\n    \"http://shop.example.test:8080/a\"\n  ],\n  \"authentication\": \"none\",\n  \"probeHttp3\": true\n}\n"
    );
    let read = parse_project(&bytes).unwrap();
    assert_eq!(read, saved);
    // The query is requested again, while the report keeps only the path.
    assert_eq!(
        read.plan().requests()[0],
        "https://shop.example.test/search?q=shoes"
    );
    assert_eq!(
        read.plan().addresses()[0],
        "https://shop.example.test/search"
    );
    assert_eq!(render_project(&read).unwrap(), bytes);
}

#[test]
fn a_hand_written_project_may_leave_out_the_settings_with_defaults() {
    let read =
        parse_project(b"\xef\xbb\xbf{\"addresses\": [\"example.test\"], \"schemaVersion\": 1}\r\n")
            .unwrap();
    assert_eq!(read.plan().requests(), ["https://example.test/"]);
    assert_eq!(read.plan().authentication(), RequestAuthentication::None);
    assert!(!read.probe_http3());
    let bearer = parse_project(
        br#"{"schemaVersion":1,"addresses":["https://api.example.test/v1"],"authentication":"bearer","probeHttp3":false}"#,
    )
    .unwrap();
    assert_eq!(
        bearer.plan().authentication(),
        RequestAuthentication::Bearer
    );
}

#[test]
fn every_rejected_project_names_what_is_wrong() {
    let setting = |key: &'static str, name: &str| ProjectError {
        setting: Some(name.to_owned()),
        ..ProjectError::from(key)
    };
    let at = |key: &'static str, index: usize| ProjectError {
        index: Some(index),
        ..ProjectError::from(key)
    };
    let cases: Vec<(&str, ProjectError)> = vec![
        (
            "",
            ProjectError {
                line: Some(1),
                ..ProjectError::from("error.projectSyntax")
            },
        ),
        (
            "{\n  \"schemaVersion\": 1,\n  \"addresses\": [\"a.test\"],,\n}",
            ProjectError {
                line: Some(3),
                ..ProjectError::from("error.projectSyntax")
            },
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test"]} {}"#,
            ProjectError {
                line: Some(1),
                ..ProjectError::from("error.projectSyntax")
            },
        ),
        (r#"["https://a.test/"]"#, "error.projectObject".into()),
        (
            r#"{"schemaVersion":3,"authentication":"none","entries":[]}"#,
            "error.projectIsReport".into(),
        ),
        (r#"{"addresses":["a.test"]}"#, "error.projectVersion".into()),
        (
            r#"{"schemaVersion":2,"addresses":["a.test"],"scope":"x"}"#,
            "error.projectVersion".into(),
        ),
        (
            r#"{"schemaVersion":1.0,"addresses":["a.test"]}"#,
            "error.projectVersion".into(),
        ),
        (
            r#"{"schemaVersion":"1","addresses":["a.test"]}"#,
            "error.projectVersion".into(),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test"],"addresses":["b.test"]}"#,
            setting("error.projectRepeated", "addresses"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test"],"probeHTTP3":true}"#,
            setting("error.projectUnknown", "probeHTTP3"),
        ),
        (
            r#"{"schemaVersion":1}"#,
            setting("error.projectMissing", "addresses"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":"a.test"}"#,
            setting("error.projectValue", "addresses"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test",7]}"#,
            setting("error.projectValue", "addresses"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test"],"authentication":"Bearer"}"#,
            setting("error.projectValue", "authentication"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test"],"probeHttp3":"yes"}"#,
            setting("error.projectValue", "probeHttp3"),
        ),
        (
            r#"{"schemaVersion":1,"addresses":[]}"#,
            "error.addressListEmpty".into(),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test","ftp://b.test/"]}"#,
            at("error.invalidUrl", 1),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["a.test/x","a.test/x?y=1"]}"#,
            at("error.addressRepeated", 1),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/","http://a.test/"],"authentication":"bearer"}"#,
            at("error.bearerHttps", 1),
        ),
        (
            r#"{"schemaVersion":1,"addresses":["https://a.test/","https://b.test/"],"authentication":"bearer"}"#,
            at("error.bearerOneOrigin", 1),
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(error(text), expected, "{text}");
    }
    let many: Vec<String> = (0..=MAX_SCAN_ADDRESSES)
        .map(|index| format!("\"a.test/{index}\""))
        .collect();
    assert_eq!(
        error(&format!(
            "{{\"schemaVersion\":1,\"addresses\":[{}]}}",
            many.join(",")
        )),
        "error.addressListLimit".into()
    );
    assert_eq!(
        parse_project(b"{\"schemaVersion\":1,\"addresses\":[\"\xff\"]}").unwrap_err(),
        "error.projectText".into()
    );
}

#[test]
fn a_setting_name_from_the_file_is_shown_safely() {
    let hostile = format!("\u{1b}[31mred\u{202e}{}", "x".repeat(100));
    let read = error(&format!(
        "{{\"schemaVersion\":1,\"addresses\":[\"a.test\"],{}:true}}",
        serde_json::to_string(&hostile).unwrap()
    ));
    let shown = read.setting.unwrap();
    assert!(shown.starts_with("?[31mred?xxx"));
    assert!(shown.ends_with("..."));
    assert_eq!(shown.chars().count(), MAX_SHOWN_NAME_CHARS + 3);
    assert!(shown.chars().all(|ch| ch.is_ascii_graphic() || ch == ' '));
}

#[test]
fn messages_fill_the_setting_line_and_address() {
    let message = |error: ProjectError| error.message(Language::En);
    let value = message(ProjectError::setting("error.projectValue", "probeHttp3"));
    assert!(
        value.contains("probeHttp3")
            && value.contains(Language::En.text("project.expected.probeHttp3"))
    );
    assert!(!value.contains('{'));
    // A name that looks like a placeholder is shown as written.
    let unknown = message(ProjectError::setting("error.projectUnknown", "{line}"));
    assert!(unknown.contains("{line}"));
    let syntax = message(ProjectError {
        line: Some(7),
        ..ProjectError::from("error.projectSyntax")
    });
    assert!(syntax.contains('7') && !syntax.contains('{'));
    let address = message(ProjectError {
        index: Some(2),
        ..ProjectError::from("error.invalidUrl")
    });
    assert!(address.contains('3') && address.contains(Language::En.text("error.invalidUrl")));
    for key in [
        "error.projectRead",
        "error.projectSize",
        "error.projectText",
        "error.projectSyntax",
        "error.projectObject",
        "error.projectIsReport",
        "error.projectVersion",
        "error.projectRepeated",
        "error.projectUnknown",
        "error.projectMissing",
        "error.projectValue",
        "error.projectPath",
        "error.projectExists",
        "error.projectWrite",
        "project.addressError",
    ] {
        for language in [Language::En, Language::Pl] {
            assert_ne!(language.text(key), key, "{key} has no text");
        }
    }
    for name in SETTINGS.iter().skip(1) {
        let key = format!("project.expected.{name}");
        assert_ne!(Language::Pl.text(&key), key);
    }
}

#[test]
fn saving_keeps_or_replaces_an_existing_file_as_asked() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("shop.json");
    let first = project(&["https://shop.example.test/"], false, false);
    save_project(&first, &path, SaveMode::NewFile).unwrap();
    assert_eq!(load_project(&path).unwrap(), first);
    let second = project(
        &[
            "https://shop.example.test/",
            "https://shop.example.test/cart",
        ],
        true,
        true,
    );
    assert_eq!(
        save_project(&second, &path, SaveMode::NewFile),
        Err("error.projectExists".into())
    );
    assert_eq!(load_project(&path).unwrap(), first);
    save_project(&second, &path, SaveMode::Replace).unwrap();
    assert_eq!(load_project(&path).unwrap(), second);
    assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    assert_eq!(
        load_project(&directory.path().join("missing.json")),
        Err("error.projectRead".into())
    );
    std::fs::write(&path, vec![b' '; MAX_PROJECT_BYTES + 1]).unwrap();
    assert_eq!(load_project(&path), Err("error.projectSize".into()));
}

#[test]
fn a_report_and_a_project_each_say_what_the_other_file_is() {
    let bytes = render_project(&project(&["https://a.test/"], false, false)).unwrap();
    assert_eq!(
        crate::import::parse_scan(&bytes).unwrap_err(),
        crate::import::ImportError::Project
    );
}
