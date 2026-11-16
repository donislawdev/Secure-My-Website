const KEYS: [&str; 5] = [
    "value.cspPolicyNone",
    "value.cspPolicyWildcard",
    "value.cspPolicyDuplicates",
    "value.cspPolicyNames",
    "value.cspPolicyOther",
];

#[derive(Default)]
pub(super) struct NameBudget {
    count: usize,
    bytes: usize,
}

impl NameBudget {
    pub(super) fn accept(&mut self, name: &str) -> bool {
        if self.count == 64 || name.len() > 2048 - self.bytes {
            return false;
        }
        self.count += 1;
        self.bytes += name.len();
        true
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-#=_/@.%".contains(&b))
}

pub(super) fn project(source: &str, budget: &mut NameBudget) -> Option<(Vec<String>, Vec<String>)> {
    let mut present = [false; KEYS.len()];
    let mut names = Vec::new();
    for token in source.split_ascii_whitespace() {
        let index = if token.eq_ignore_ascii_case("'none'") {
            0
        } else if token == "*" {
            1
        } else if token.eq_ignore_ascii_case("'allow-duplicates'") {
            2
        } else if valid_name(token) {
            // Names are case-sensitive identifiers, not URLs or translation keys.
            if !names.iter().any(|name| name == token) {
                if !budget.accept(token) {
                    return None;
                }
                names.push(token.to_owned());
            }
            3
        } else {
            4
        };
        present[index] = true;
    }
    let mut values: Vec<String> = KEYS
        .iter()
        .zip(present)
        .filter(|(_, set)| *set)
        .map(|(key, _)| (*key).to_owned())
        .collect();
    if values.is_empty() {
        values.push("value.cspPolicyEmpty".to_owned());
    }
    Some((values, names))
}

pub(super) fn valid(values: &[String], names: Option<&[String]>) -> bool {
    if values.iter().any(|v| v == "value.cspPolicyNames") != names.is_some() {
        return false;
    }
    if let Some(names) = names
        && (names.is_empty()
            || names
                .iter()
                .enumerate()
                .any(|(i, n)| !valid_name(n) || names[..i].contains(n)))
    {
        return false;
    }
    matches!(values, [value] if value == "value.cspPolicyEmpty")
        || (!values.is_empty()
            && values.len() <= KEYS.len()
            && values
                .iter()
                .enumerate()
                .all(|(i, v)| KEYS.contains(&v.as_str()) && !values[..i].contains(v)))
}

pub(super) fn notes(
    values: &[String],
    names: &[String],
    report_only: bool,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let has = |key| values.iter().any(|v| v == key);
    let wildcard = has("value.cspPolicyWildcard");
    let mut uses = vec![if wildcard {
        "csp.policyAnyName"
    } else if names.is_empty() {
        "csp.policyNoNames"
    } else {
        "csp.policyListedNames"
    }];
    uses.push(if has("value.cspPolicyDuplicates") {
        "csp.policyDuplicates"
    } else {
        "csp.policyUnique"
    });
    if report_only {
        uses.push("csp.policyReportOnly");
    }
    let mut explanations = Vec::new();
    if has("value.cspPolicyNone") && values.len() > 1 {
        explanations.push("csp.policyNoneMixed");
    }
    if has("value.cspPolicyOther") {
        explanations.push("csp.policyOther");
    }
    if wildcard || names.iter().any(|n| n == "default") {
        explanations.push("csp.policyDefault");
    }
    explanations.extend(["csp.policyCreation", "csp.policyScope"]);
    (uses, explanations)
}
