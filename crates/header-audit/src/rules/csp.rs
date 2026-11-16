//! One bounded directive inventory with script and frame-ancestors assessments.
//! This is not a browser policy evaluator or a full source-expression validator.

use super::finding;
use crate::{Finding, Status};
use reqwest::header::HeaderMap;
#[cfg(test)]
mod compilation_tests;
#[cfg(test)]
mod duplicate_tests;
mod hosts;
#[cfg(test)]
mod inline_tests;
pub(crate) mod inventory;
#[cfg(test)]
mod none_tests;
mod sandbox;
#[cfg(test)]
mod sandbox_tests;
mod selection;
#[cfg(test)]
mod strict_dynamic_tests;
mod trusted_policies;
#[cfg(test)]
mod trusted_policies_tests;
mod trusted_types;
#[cfg(test)]
mod trusted_types_tests;
#[cfg(test)]
mod unsafe_hashes_tests;
mod upgrade;
#[cfg(test)]
mod upgrade_tests;
#[cfg(test)]
mod url_assessment_tests;
use inventory::{CspInventory, InventoryBuilder, PolicyList};

const MAX_POLICIES: usize = 32;
const MAX_DIRECTIVES: usize = 128;
const DIRECTIVES: [&str; 23] = [
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "frame-ancestors",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "connect-src",
    "font-src",
    "object-src",
    "base-uri",
    "form-action",
    "worker-src",
    "frame-src",
    "media-src",
    "manifest-src",
    "child-src",
    "sandbox",
    "upgrade-insecure-requests",
    "require-trusted-types-for",
    "trusted-types",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FrameAncestors {
    Absent,
    Deny,
    SameOrigin,
    Other,
}

#[derive(Clone, Copy)]
pub(super) enum Issue {
    Uncertain,
    Limited,
}

#[derive(Clone, Copy)]
pub(super) struct Inspection {
    pub(super) frames: FrameAncestors,
    pub(super) single_policy: bool,
    script_detail: &'static str,
    element_wildcard: Option<bool>,
}

impl Inspection {
    pub(super) const EMPTY: Self = Self {
        frames: FrameAncestors::Absent,
        single_policy: false,
        script_detail: "detail.cspEmpty",
        element_wildcard: None,
    };
}

pub(super) fn evaluate(
    headers: &HeaderMap,
    inspection: Result<Inspection, Issue>,
    facts: &mut Vec<crate::evidence::SettingFact>,
) -> Finding {
    use crate::evidence::SettingFact;
    if headers.contains_key("content-security-policy")
        || headers.contains_key("content-security-policy-report-only")
    {
        let value = match (
            headers.contains_key("content-security-policy"),
            headers.contains_key("content-security-policy-report-only"),
        ) {
            (true, true) => "value.bothPolicies",
            (true, false) => "value.enforcement",
            _ => "value.reportOnly",
        };
        facts.push(SettingFact::new("fact.csp.mode", value));
    }
    if let Ok(Inspection {
        element_wildcard: Some(wildcard),
        ..
    }) = inspection
    {
        facts.push(SettingFact::new(
            "fact.csp.elementWildcard",
            if wildcard {
                "value.flagPresent"
            } else {
                "value.flagAbsent"
            },
        ));
    }
    if !headers.contains_key("content-security-policy") {
        return finding(
            "csp",
            Status::Warning,
            if headers.contains_key("content-security-policy-report-only") {
                "detail.cspReportOnly"
            } else {
                "detail.cspMissing"
            },
        );
    }
    finding(
        "csp",
        Status::Review,
        match inspection {
            Ok(value) => value.script_detail,
            Err(Issue::Uncertain) => "detail.cspUncertain",
            Err(Issue::Limited) => "detail.cspLimited",
        },
    )
}

/// Shared header byte/field limits must be checked before calling this function.
/// Borrowed directive values last only until the end of each policy iteration.
pub(super) fn inspect(
    headers: &HeaderMap,
    settings: &mut crate::ObservedSettings,
) -> Result<Inspection, Issue> {
    let inspect_header = |header: &'static str, assess_enforcement| {
        if !headers.contains_key(header) {
            return (Ok(Inspection::EMPTY), None);
        }
        let mut builder = InventoryBuilder::new();
        let result = inspect_list(headers, header, &mut builder, assess_enforcement);
        let list = match result {
            Ok(_) => builder.finish(),
            Err(Issue::Limited) => PolicyList::Limit,
            Err(Issue::Uncertain) => PolicyList::Unsupported,
        };
        (result, Some(list))
    };
    let (assessment, enforced) = inspect_header("content-security-policy", true);
    let (_, report_only) = inspect_header("content-security-policy-report-only", false);
    if enforced.is_some() || report_only.is_some() {
        settings.csp = Some(CspInventory {
            enforced,
            report_only,
        });
    }
    assessment
}

fn inspect_list(
    headers: &HeaderMap,
    header: &str,
    inventory: &mut InventoryBuilder,
    assess_enforcement: bool,
) -> Result<Inspection, Issue> {
    let mut result = Inspection::EMPTY;
    let mut policies = 0;
    let mut directives = 0;
    let mut nonempty_policies = 0;
    for value in headers.get_all(header) {
        let value = value.to_str().map_err(|_| Issue::Uncertain)?;
        // Preserve the framing inspector's supported syntax and fail closed on
        // quoted delimiters. Unassessed does not mean a browser rejects the CSP.
        if value.contains('"')
            || !value
                .bytes()
                .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
        {
            return Err(Issue::Uncertain);
        }
        for policy in value.split(',') {
            policies += 1;
            if policies > MAX_POLICIES {
                return Err(Issue::Limited);
            }
            let mut sources = [None; DIRECTIVES.len()];
            let mut duplicates = [0_u16; DIRECTIVES.len()];
            let mut nonempty = false;
            let mut other_directives = false;
            for directive in policy.split(';') {
                directives += 1;
                if directives > MAX_DIRECTIVES {
                    return Err(Issue::Limited);
                }
                let directive = directive.trim_matches([' ', '\t']);
                if directive.is_empty() {
                    continue;
                }
                let (name, value) = directive.split_once([' ', '\t']).unwrap_or((directive, ""));
                if !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return Err(Issue::Uncertain);
                }
                nonempty = true;
                if let Some(index) = DIRECTIVES
                    .iter()
                    .position(|known| name.eq_ignore_ascii_case(known))
                {
                    if sources[index].is_some() {
                        // The shared directive budget bounds every counter.
                        duplicates[index] += 1;
                    } else {
                        sources[index] = Some(value);
                    }
                } else {
                    other_directives = true;
                }
            }
            if nonempty {
                inventory.record(&sources, &duplicates, other_directives);
                if !assess_enforcement {
                    continue;
                }
                nonempty_policies += 1;
                result.single_policy = nonempty_policies == 1;
                // Report the literal token only for one enforcing policy and a
                // declared element source list (including its standard fallback).
                result.element_wildcard = if nonempty_policies == 1 {
                    sources[2]
                        .or(sources[1])
                        .or(sources[0])
                        .map(|list| has_keyword(Some(list), "*"))
                } else {
                    None
                };
                result.script_detail = if nonempty_policies == 1 {
                    script_detail(&sources)
                } else {
                    "detail.cspMultiple"
                };
            }
            if let Some(value) = sources[4] {
                let mut tokens = value.split_ascii_whitespace();
                let first = tokens.next();
                let only = tokens.next().is_none();
                if only && first.is_none_or(|source| source.eq_ignore_ascii_case("'none'")) {
                    result.frames = FrameAncestors::Deny;
                } else if only && first.is_some_and(|source| source.eq_ignore_ascii_case("'self'"))
                {
                    if result.frames != FrameAncestors::Deny {
                        result.frames = FrameAncestors::SameOrigin;
                    }
                } else if result.frames == FrameAncestors::Absent {
                    result.frames = FrameAncestors::Other;
                }
            }
        }
    }
    Ok(result)
}

fn script_detail(sources: &[Option<&str>; DIRECTIVES.len()]) -> &'static str {
    let [
        default_src,
        script_src,
        script_src_elem,
        script_src_attr,
        ..,
    ] = *sources;
    let base = script_src.or(default_src);
    let elements = script_src_elem.or(base);
    let attributes = script_src_attr.or(base);
    let inline =
        has_keyword(elements, "'unsafe-inline'") || has_keyword(attributes, "'unsafe-inline'");
    let eval = has_keyword(base, "'unsafe-eval'");
    match (inline, eval) {
        (true, true) => "detail.cspInlineEval",
        (true, false) => "detail.cspInline",
        (false, true) => "detail.cspEval",
        (false, false) if base.is_some() => "detail.cspScriptSources",
        (false, false) if elements.is_some() || attributes.is_some() => "detail.cspScriptPartial",
        (false, false) => "detail.cspNoScriptPolicy",
    }
}

fn has_keyword(sources: Option<&str>, keyword: &str) -> bool {
    sources.is_some_and(|value| {
        value
            .split_ascii_whitespace()
            .any(|source| source.eq_ignore_ascii_case(keyword))
    })
}
