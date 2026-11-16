pub(super) fn categories(source: &str) -> Vec<String> {
    // Arguments are not source expressions. Never retain their payloads.
    vec![
        if source.trim_matches([' ', '\t']).is_empty() {
            "value.cspUpgrade"
        } else {
            "value.cspUpgradeArguments"
        }
        .to_owned(),
    ]
}

pub(super) fn valid(values: &[String]) -> bool {
    matches!(values, [value] if matches!(value.as_str(), "value.cspUpgrade" | "value.cspUpgradeArguments"))
}

pub(super) fn notes(
    values: &[String],
    report_only: bool,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let arguments = values.iter().any(|v| v == "value.cspUpgradeArguments");
    let uses = vec![if report_only {
        "csp.upgradeIgnored"
    } else if arguments {
        "csp.upgradeReview"
    } else {
        "csp.upgradeRequested"
    }];
    let mut explanations = Vec::new();
    if arguments {
        explanations.push("csp.upgradeArguments");
    }
    if !report_only {
        explanations.extend(["csp.upgradeTransport", "csp.upgradeFailure"]);
    }
    explanations.extend(["csp.upgradeHsts", "csp.upgradeScope"]);
    (uses, explanations)
}
