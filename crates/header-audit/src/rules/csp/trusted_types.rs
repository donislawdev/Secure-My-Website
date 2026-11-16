pub(super) fn categories(source: &str) -> Vec<String> {
    // Sink groups are case-sensitive keywords, never URL source expressions.
    let mut script = false;
    let mut other = false;
    for token in source.split_ascii_whitespace() {
        if token == "'script'" {
            script = true;
        } else {
            other = true;
        }
    }
    let mut values = Vec::new();
    if script {
        values.push("value.cspTrustedTypesScript".to_owned());
    }
    if other {
        values.push("value.cspTrustedTypesOther".to_owned());
    }
    if values.is_empty() {
        values.push("value.cspTrustedTypesEmpty".to_owned());
    }
    values
}

pub(super) fn valid(values: &[String]) -> bool {
    if matches!(values, [value] if value == "value.cspTrustedTypesEmpty") {
        return true;
    }
    !values.is_empty()
        && values.len() <= 2
        && values.iter().enumerate().all(|(i, value)| {
            !values[..i].contains(value)
                && matches!(
                    value.as_str(),
                    "value.cspTrustedTypesScript" | "value.cspTrustedTypesOther"
                )
        })
}

pub(super) fn notes(
    values: &[String],
    report_only: bool,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let script = values.iter().any(|v| v == "value.cspTrustedTypesScript");
    let uses = vec![if !script {
        "csp.trustedTypesNoGroup"
    } else if report_only {
        "csp.trustedTypesReported"
    } else {
        "csp.trustedTypesRequired"
    }];
    let mut explanations = Vec::new();
    if values.iter().any(|v| v == "value.cspTrustedTypesOther") {
        explanations.push("csp.trustedTypesOther");
    }
    if script {
        explanations.push("csp.trustedTypesInput");
    }
    explanations.extend(["csp.trustedTypesSeparate", "csp.trustedTypesScope"]);
    (uses, explanations)
}
