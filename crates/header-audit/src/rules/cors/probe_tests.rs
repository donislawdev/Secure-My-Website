use super::exposure_tests::report;
use super::{apply_probe, probe_outcome};
use crate::{
    Status,
    cors_probe::{
        CorsAnswer, CorsProbe, CorsResult, CorsTest, OTHER_SITE,
        preflight::{ChangeMethod, Preflight, PreflightResult},
    },
    export::ReportFormat,
    test_support::{parse_report, render_report, report_json},
    text::Language,
};
use reqwest::header::{HeaderMap, HeaderValue};

fn answer(test: CorsTest, result: CorsResult) -> CorsAnswer {
    let origin = match test {
        CorsTest::OtherSite => OTHER_SITE,
        CorsTest::Null => "null",
        CorsTest::Prefix => "https://example.test.secure-my-website.invalid",
        CorsTest::Http => "http://example.test",
    };
    CorsAnswer {
        test,
        origin: origin.into(),
        status: match result {
            CorsResult::Failed { .. } => None,
            CorsResult::Redirect {} => Some(302),
            CorsResult::RateLimited {} => Some(429),
            _ => Some(200),
        },
        result,
    }
}

const fn allowed(credentials: bool) -> CorsResult {
    CorsResult::Allowed {
        credentials,
        vary_origin: false,
    }
}

/// Every test refused except `test`, which gets `result`.
fn probe(test: CorsTest, result: CorsResult) -> CorsProbe {
    if test == CorsTest::OtherSite && result.allows() {
        return CorsProbe {
            answers: vec![answer(test, result)],
            preflight: None,
        };
    }
    CorsProbe {
        answers: [
            CorsTest::OtherSite,
            CorsTest::Null,
            CorsTest::Prefix,
            CorsTest::Http,
        ]
        .into_iter()
        .map(|each| {
            if each == test {
                answer(each, result.clone())
            } else {
                answer(each, CorsResult::NotAllowed {})
            }
        })
        .collect(),
        preflight: None,
    }
}

const fn may_send(credentials: bool) -> Option<Preflight> {
    Some(Preflight {
        status: Some(204),
        result: PreflightResult::Allowed {
            credentials,
            json: true,
            methods: Vec::new(),
        },
    })
}

fn headers(fields: &[(&'static str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        map.append(*name, HeaderValue::from_str(value).unwrap());
    }
    map
}

#[test]
fn each_answer_that_lets_a_site_in_has_its_own_result() {
    for (test, result, expected) in [
        (
            CorsTest::OtherSite,
            allowed(true),
            (Status::Warning, "detail.corsProbeAnyCredentials"),
        ),
        (
            CorsTest::OtherSite,
            allowed(false),
            (Status::Review, "detail.corsProbeAny"),
        ),
        (
            CorsTest::OtherSite,
            CorsResult::AnySite {},
            (Status::Review, "detail.corsWildcard"),
        ),
        (
            CorsTest::Null,
            allowed(true),
            (Status::Warning, "detail.corsNullCredentials"),
        ),
        (
            CorsTest::Null,
            allowed(false),
            (Status::Review, "detail.corsNull"),
        ),
        (
            CorsTest::Prefix,
            allowed(true),
            (Status::Warning, "detail.corsProbePrefixCredentials"),
        ),
        (
            CorsTest::Prefix,
            allowed(false),
            (Status::Review, "detail.corsProbePrefix"),
        ),
        (
            CorsTest::Http,
            allowed(true),
            (Status::Review, "detail.corsProbeHttpCredentials"),
        ),
        (
            CorsTest::Http,
            allowed(false),
            (Status::Info, "detail.corsProbeHttp"),
        ),
    ] {
        let probe = probe(test, result.clone());
        assert!(probe.valid(), "{probe:?}");
        assert_eq!(probe_outcome(&probe), Some(expected), "{test:?} {result:?}");
    }
    // Refusals, redirects and failures let no site in, so they change nothing.
    for result in [
        CorsResult::NotAllowed {},
        CorsResult::Redirect {},
        CorsResult::RateLimited {},
        CorsResult::Failed {
            key: "error.timeout".into(),
        },
    ] {
        assert_eq!(probe_outcome(&probe(CorsTest::Null, result)), None);
    }
    // The most serious answer wins, the first test at the same level.
    let mut both = probe(CorsTest::Http, allowed(true));
    both.answers[2].result = allowed(true);
    assert_eq!(
        probe_outcome(&both),
        Some((Status::Warning, "detail.corsProbePrefixCredentials"))
    );
    both.answers[1].result = allowed(false);
    both.answers[2].result = allowed(false);
    assert_eq!(
        probe_outcome(&both),
        Some((Status::Review, "detail.corsNull"))
    );
}

/// Reading with cookies is already the worst, so sending wins only over less than that.
#[test]
fn a_site_that_may_send_changes_has_a_result_of_its_own() {
    let with = |test, result, preflight| {
        let mut probe = probe(test, result);
        probe.preflight = preflight;
        assert!(probe.valid(), "{probe:?}");
        probe_outcome(&probe)
    };
    let refused = CorsResult::NotAllowed {};
    let cookies = Some((Status::Warning, "detail.corsPreflightCredentials"));
    let open = Some((Status::Review, "detail.corsPreflight"));
    for (test, result, credentials, expected) in [
        (CorsTest::Null, refused.clone(), true, cookies),
        (CorsTest::Null, refused, false, open),
        (CorsTest::Null, allowed(false), true, cookies),
        (CorsTest::Http, allowed(false), false, open),
        (
            CorsTest::Null,
            allowed(true),
            true,
            Some((Status::Warning, "detail.corsNullCredentials")),
        ),
        (
            CorsTest::OtherSite,
            CorsResult::AnySite {},
            false,
            Some((Status::Review, "detail.corsWildcard")),
        ),
    ] {
        let found = with(test, result.clone(), may_send(credentials));
        assert_eq!(found, expected, "{test:?} {result:?} {credentials}");
    }
    for (status, result) in [
        (Some(200), PreflightResult::NotAllowed {}),
        (Some(302), PreflightResult::Redirect {}),
        (Some(429), PreflightResult::RateLimited {}),
        (
            None,
            PreflightResult::Failed {
                key: "error.timeout".into(),
            },
        ),
    ] {
        let asked = Some(Preflight { status, result });
        let found = with(CorsTest::Null, CorsResult::NotAllowed {}, asked);
        assert_eq!(found, None);
    }
}

#[test]
fn the_answer_replaces_the_result_without_origin_only_when_it_says_more() {
    let wildcard_credentials = [
        ("access-control-allow-origin", "*"),
        ("access-control-allow-credentials", "true"),
    ];
    let named = [("access-control-allow-origin", "https://app.example.test")];
    let named_credentials = [
        ("access-control-allow-origin", "https://app.example.test"),
        ("access-control-allow-credentials", "true"),
    ];
    for (base, probe, expected) in [
        // Nothing declared without Origin, the copied Origin is the finding.
        (
            &[][..],
            probe(CorsTest::OtherSite, allowed(true)),
            "detail.corsProbeAnyCredentials",
        ),
        (
            &[][..],
            probe(CorsTest::Http, allowed(false)),
            "detail.corsProbeHttp",
        ),
        // * with cookies without Origin says more than * with Origin.
        (
            &wildcard_credentials[..],
            probe(CorsTest::OtherSite, CorsResult::AnySite {}),
            "detail.corsWildcardCredentials",
        ),
        (
            &[][..],
            probe(CorsTest::OtherSite, CorsResult::AnySite {}),
            "detail.corsWildcard",
        ),
        // A less serious answer keeps the result without Origin.
        (
            &named_credentials[..],
            probe(CorsTest::Http, allowed(false)),
            "detail.corsExplicitCredentials",
        ),
        (
            &named[..],
            probe(CorsTest::Prefix, allowed(false)),
            "detail.corsProbePrefix",
        ),
        (
            &named[..],
            probe(CorsTest::Null, CorsResult::NotAllowed {}),
            "detail.corsExplicit",
        ),
    ] {
        let mut r = report(&headers(base), 200, false);
        apply_probe(&mut r.findings, &probe);
        let cors = r.findings.iter().find(|f| f.id == "cors").unwrap();
        assert_eq!(cors.detail_key, expected, "{base:?}");
    }
}

#[test]
fn answers_reach_every_report_format_and_read_back_unchanged() {
    let mut r = report(&HeaderMap::new(), 200, false);
    let mut found = probe(CorsTest::Prefix, allowed(true));
    found.answers[3].result = CorsResult::Failed {
        key: "error.timeout".into(),
    };
    found.answers[3].status = None;
    found.preflight = Some(Preflight {
        status: Some(204),
        result: PreflightResult::Allowed {
            credentials: true,
            json: true,
            methods: vec![ChangeMethod::Put, ChangeMethod::Delete],
        },
    });
    apply_probe(&mut r.findings, &found);
    r.settings.cors_probe = Some(found.clone());
    let encoded = render_report(&r, ReportFormat::Json, Language::En).unwrap();
    let value = report_json(&encoded);
    assert_eq!(
        value["settings"]["corsProbe"]["answers"][2]["test"],
        "prefix"
    );
    let methods = &value["settings"]["corsProbe"]["preflight"]["result"]["methods"];
    assert_eq!(*methods, serde_json::json!(["PUT", "DELETE"]));
    let reopened = parse_report(&encoded).unwrap();
    assert_eq!(reopened.settings.cors_probe.as_ref(), Some(&found));
    assert_eq!(reopened.findings, r.findings);
    let cors = reopened.findings.iter().find(|f| f.id == "cors").unwrap();
    assert_eq!(cors.guidance_key, "guidance.corsProbePrefix");
    for language in [Language::En, Language::Pl] {
        // These rows carry translated labels, not keys.
        let labels = [
            "corsProbe.otherSite",
            "corsProbe.null",
            "corsProbe.prefix",
            "corsProbe.http",
            "corsProbe.rest",
            "corsProbe.preflight",
        ]
        .map(|key| language.text(key));
        let rows = reopened.settings.display_rows("cors", language);
        let probe_rows: Vec<_> = rows
            .iter()
            .filter(|(label, _)| labels.contains(&label.as_str()))
            .collect();
        assert_eq!(probe_rows.len(), 5, "{rows:?}");
        assert!(
            probe_rows[2]
                .1
                .contains("https://example.test.secure-my-website.invalid")
        );
        assert!(probe_rows[2].1.contains("200"));
        assert!(probe_rows[4].1.contains("JSON, PUT, DELETE"));
        assert!(!probe_rows[3].1.contains("{"), "{:?}", probe_rows[3]);
        for format in [ReportFormat::Markdown, ReportFormat::Html] {
            let text =
                String::from_utf8(render_report(&reopened, format, language).unwrap()).unwrap();
            assert!(text.contains(OTHER_SITE), "{format:?}");
        }
    }
    // After an unrelated site was let in, the other requests are named as not sent.
    let any = probe(CorsTest::OtherSite, allowed(false));
    let rows = any.display_rows(Language::En);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "corsProbe.rest");
}
