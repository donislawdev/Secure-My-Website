use super::*;
use reqwest::header::HeaderValue;
use serde_json::json;

fn inventory(enforced: &[&str], report_only: &[&str]) -> crate::ObservedSettings {
    let mut headers = HeaderMap::new();
    for (name, policies) in [
        ("content-security-policy", enforced),
        ("content-security-policy-report-only", report_only),
    ] {
        for policy in policies {
            headers.append(name, HeaderValue::from_str(policy).unwrap());
        }
    }
    let mut settings = crate::ObservedSettings::default();
    let _ = inspect(&headers, &mut settings);
    assert!(settings.csp.as_ref().unwrap().valid());
    settings
}

#[test]
fn csp_duplicates_preserve_first_values_and_independent_policy_counts() {
    let settings = inventory(
        &[
            "script-src; SCRIPT-SRC https://ignored-canary.test; script-src 'nonce-secret-canary'; frame-ancestors 'none'; FRAME-ANCESTORS *",
            "script-src 'self', script-src unknown-expression; script-src *",
        ],
        &["script-src 'unsafe-inline'; script-src 'none'; script-src 'self'"],
    );
    let value = serde_json::to_value(&settings).unwrap();
    let policies = &value["csp"]["enforced"]["policies"];
    assert_eq!(
        policies[0]["duplicateDirectives"],
        json!({"script-src":2,"frame-ancestors":1})
    );
    assert_eq!(
        policies[0]["directives"]["script-src"],
        json!(["value.emptyList"])
    );
    assert_eq!(
        policies[0]["directives"]["frame-ancestors"],
        json!(["value.cspNone"])
    );
    assert_eq!(policies[1]["duplicateDirectives"], json!({}));
    assert_eq!(
        policies[1]["directives"]["script-src"],
        json!(["value.cspSelf"])
    );
    assert_eq!(policies[2]["duplicateDirectives"], json!({"script-src":1}));
    assert_eq!(
        value["csp"]["reportOnly"]["policies"][0]["duplicateDirectives"],
        json!({"script-src":2})
    );
    assert!(!value.to_string().contains("canary"));

    // Every supported name counts identical and differing repetitions alike.
    for name in DIRECTIVES {
        let policy = format!(
            "{name} 'self'; {} 'self'; {name}",
            name.to_ascii_uppercase()
        );
        let value = serde_json::to_value(inventory(&[&policy], &[])).unwrap();
        assert_eq!(
            value["csp"]["enforced"]["policies"][0]["duplicateDirectives"],
            json!({name:2})
        );
    }
}

#[test]
fn csp_duplicate_counts_do_not_turn_partial_or_missing_data_into_success() {
    for (policy, expected) in [
        (
            vec!["script-src 'self'"; 128].join(";"),
            json!({"script-src":127}),
        ),
        (vec!["script-src 'self'"; 129].join(";"), json!("limit")),
        (
            "script-src; script-src; broken=name".into(),
            json!("unsupported"),
        ),
    ] {
        let value =
            serde_json::to_value(inventory(&[&policy], &["img-src; IMG-SRC data:"])).unwrap();
        let enforced = &value["csp"]["enforced"];
        if expected.is_object() {
            assert_eq!(enforced["policies"][0]["duplicateDirectives"], expected);
        } else {
            assert_eq!(*enforced, expected);
        }
        assert_eq!(
            value["csp"]["reportOnly"]["policies"][0]["duplicateDirectives"],
            json!({"img-src":1})
        );
    }
    let value =
        serde_json::to_value(inventory(&["; , ;"], &["report-uri /a; report-uri /b"])).unwrap();
    assert_eq!(value["csp"]["enforced"]["policies"], json!([]));
    assert_eq!(
        value["csp"]["reportOnly"]["policies"][0]["duplicateDirectives"],
        json!({})
    );
    assert_eq!(
        value["csp"]["reportOnly"]["policies"][0]["otherDirectives"],
        true
    );
}
