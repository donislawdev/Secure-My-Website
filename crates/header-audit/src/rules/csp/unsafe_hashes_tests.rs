use super::*;
use crate::{ObservedSettings, export::ReportFormat, import::parse_report, text::Language};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Note {
    contexts: Vec<String>,
    #[serde(default)]
    no_hash: bool,
    #[serde(default)]
    broad_inline: bool,
    #[serde(default)]
    broad_contexts: Vec<String>,
}

#[derive(Deserialize)]
struct Case {
    input: String,
    directives: BTreeMap<String, Vec<String>>,
    notes: BTreeMap<String, Note>,
}

#[test]
fn csp_unsafe_hashes_keeps_limits_and_unrecorded_categories_explicit() {
    let full = ["default-src 'self' 'unsafe-inline' 'unsafe-hashes' 'sha256-YQ=='"; 32].join(",");
    for (input, available) in [
        (full.clone(), true),
        (
            full.replacen("default-src", "default-src 'strict-dynamic'", 1),
            false,
        ),
        ("script-src 'unsafe-hashes'; invalid=name".into(), false),
        (String::new(), false),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-security-policy",
            HeaderValue::from_str(&input).unwrap(),
        );
        headers.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("style-src-attr 'unsafe-hashes'"),
        );
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        let csp = settings.csp.as_ref().unwrap();
        assert!(csp.valid());
        let data = serde_json::to_value(csp).unwrap();
        assert_eq!(
            data["enforced"]["policies"]
                .as_array()
                .is_some_and(|p| p.len() == 32),
            available
        );
        let rows = settings.display_rows("csp", Language::En);
        assert_eq!(
            rows.iter()
                .filter(|(_, value)| value.contains("Attribute hashes ("))
                .count(),
            if available { 33 } else { 1 }
        );
    }
    for values in [
        vec!["value.otherExpressions", "value.cspHash"],
        vec!["value.cspUnsafeHashes", "value.cspUnsafeHashes"],
        vec!["value.cspUnsafeHashesFuture"],
    ] {
        let csp: CspInventory = serde_json::from_value(serde_json::json!({"enforced":{"policies":[{"directives":{"script-src":values},"otherDirectives":false}]}})).unwrap();
        if values[0] == "value.otherExpressions" {
            assert!(csp.valid());
            let mut rows = Vec::new();
            csp.append_rows(&mut rows, Language::En);
            assert!(rows.iter().all(|(_, v)| !v.contains("Attribute hashes (")));
        } else {
            assert!(!csp.valid());
        }
    }
}

#[test]
fn csp_unsafe_hashes_notes_survive_parsing_and_saved_reports() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/csp-unsafe-hashes-notes.json"
    ))
    .unwrap();
    for case in cases {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        for name in [
            "content-security-policy",
            "content-security-policy-report-only",
        ] {
            headers.insert(name, HeaderValue::from_str(&case.input).unwrap());
            // A hash in another policy must never satisfy this policy's missing hash.
            headers.append(name, HeaderValue::from_static("default-src 'sha256-YQ=='"));
        }
        let mut settings = ObservedSettings::default();
        let _ = inspect(&headers, &mut settings);
        assert!(settings.csp.as_ref().unwrap().valid());
        assert_eq!(
            serde_json::to_value(&settings).unwrap()["csp"]["enforced"]["policies"][0]["directives"],
            serde_json::to_value(&case.directives).unwrap(),
            "{}",
            case.input
        );
        let report = crate::Report {
            settings: Some(settings),
            schema_version: 3,
            http_version: None,
            http3_probe: None,
            authentication: crate::auth::RequestAuthentication::None,
            origin: "https://example.test".into(),
            http_status: 200,
            redirects_followed: 0,
            redirect_stopped: false,
            header_count: headers.len(),
            elapsed_ms: 0,
            findings: crate::evaluate(
                &reqwest::Url::parse("https://example.test").unwrap(),
                200,
                &headers,
                false,
            )
            .unwrap(),
        };
        let json = crate::export::render_report(&report, ReportFormat::Json, Language::En).unwrap();
        assert!(
            !std::str::from_utf8(&json)
                .unwrap()
                .contains("private-canary")
        );
        let reopened = parse_report(&json).unwrap();
        assert_eq!(report.findings, reopened.findings);
        for language in [Language::En, Language::Pl] {
            let rows = reopened
                .settings
                .as_ref()
                .unwrap()
                .display_rows("csp", language);
            let md = String::from_utf8(
                crate::export::render_report(&reopened, ReportFormat::Markdown, language).unwrap(),
            )
            .unwrap()
            .replace('\\', "");
            for (name, values) in &case.directives {
                let absent = Note::default();
                let note = case.notes.get(name).unwrap_or(&absent);
                let labels = |contexts: &[String]| {
                    contexts
                        .iter()
                        .map(|s| language.text(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let broad = if note.broad_inline {
                    &note.contexts
                } else {
                    &note.broad_contexts
                };
                let expected = [
                    (
                        "csp.unsafeHashesAttributes",
                        &note.contexts,
                        !note.contexts.is_empty(),
                    ),
                    ("csp.unsafeHashesNoHash", &note.contexts, note.no_hash),
                    ("csp.unsafeHashesBroadInline", broad, !broad.is_empty()),
                ];
                for mode in ["value.enforcement", "value.reportOnly"] {
                    let policy = language
                        .text("csp.policy")
                        .replace("{mode}", language.text(mode))
                        .replace("{number}", "1");
                    let label = language
                        .text("csp.directive")
                        .replace("{policy}", &policy)
                        .replace("{name}", name);
                    let value = &rows.iter().find(|(k, _)| k == &label).unwrap().1;
                    assert_eq!(
                        value.contains(language.text("value.cspUnsafeHashes")),
                        values.iter().any(|v| v == "value.cspUnsafeHashes")
                    );
                    for (key, contexts, present) in &expected {
                        assert_ne!(language.text(key), *key);
                        let text = language.text(key).replace("{contexts}", &labels(contexts));
                        assert_eq!(
                            value.lines().any(|line| line == text),
                            *present,
                            "{}: {name}: {key}",
                            case.input
                        );
                        if *present {
                            assert!(md.contains(&text));
                        }
                    }
                }
            }
            let prefix = language
                .text("csp.unsafeHashesAttributes")
                .split("{contexts}")
                .next()
                .unwrap();
            assert!(!prefix.is_empty());
            assert_eq!(
                rows.iter()
                    .map(|(_, v)| v.matches(prefix).count())
                    .sum::<usize>(),
                case.notes.len() * 2
            );
        }
    }
}
