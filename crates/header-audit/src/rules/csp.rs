//! One bounded scan for script declarations and frame-ancestors.
//! This is not a browser policy evaluator or a full source-expression validator.

use super::finding;
use crate::{Finding, Status};
use reqwest::header::HeaderMap;

const MAX_POLICIES: usize = 32;
const MAX_DIRECTIVES: usize = 128;
const DIRECTIVES: [(&str, &str); 19] = [
    ("default-src", "fact.csp.default-src"),
    ("script-src", "fact.csp.script-src"),
    ("script-src-elem", "fact.csp.script-src-elem"),
    ("script-src-attr", "fact.csp.script-src-attr"),
    ("frame-ancestors", "fact.csp.frame-ancestors"),
    ("style-src", "fact.csp.style-src"),
    ("style-src-elem", "fact.csp.style-src-elem"),
    ("style-src-attr", "fact.csp.style-src-attr"),
    ("img-src", "fact.csp.img-src"),
    ("connect-src", "fact.csp.connect-src"),
    ("font-src", "fact.csp.font-src"),
    ("object-src", "fact.csp.object-src"),
    ("base-uri", "fact.csp.base-uri"),
    ("form-action", "fact.csp.form-action"),
    ("worker-src", "fact.csp.worker-src"),
    ("frame-src", "fact.csp.frame-src"),
    ("media-src", "fact.csp.media-src"),
    ("manifest-src", "fact.csp.manifest-src"),
    ("child-src", "fact.csp.child-src"),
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
pub(super) struct Inspection<'a> {
    pub(super) frames: FrameAncestors,
    pub(super) single_policy: bool,
    script_detail: &'static str,
    element_wildcard: Option<bool>,
    single_sources: Option<[Option<&'a str>; DIRECTIVES.len()]>,
}

impl Inspection<'_> {
    pub(super) const EMPTY: Self = Self {
        frames: FrameAncestors::Absent,
        single_policy: false,
        script_detail: "detail.cspEmpty",
        element_wildcard: None,
        single_sources: None,
    };
}

pub(super) fn evaluate(
    headers: &HeaderMap,
    inspection: Result<Inspection<'_>, Issue>,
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
    if let Ok(Inspection {
        single_sources: Some(sources),
        ..
    }) = inspection
    {
        for ((_, label), source) in DIRECTIVES.iter().zip(sources) {
            if let Some(value) = source {
                source_facts(label, value, facts);
            }
        }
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
pub(super) fn inspect(headers: &HeaderMap) -> Result<Inspection<'_>, Issue> {
    let mut result = Inspection::EMPTY;
    let mut policies = 0;
    let mut directives = 0;
    let mut nonempty_policies = 0;
    for value in headers.get_all("content-security-policy") {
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
            let mut nonempty = false;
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
                for (index, (known, _)) in DIRECTIVES.iter().enumerate() {
                    if name.eq_ignore_ascii_case(known) {
                        // Empty is still present. The first directive wins.
                        sources[index].get_or_insert(value);
                        break;
                    }
                }
            }
            if nonempty {
                nonempty_policies += 1;
                result.single_policy = nonempty_policies == 1;
                result.single_sources = result.single_policy.then_some(sources);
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

fn source_facts(label: &'static str, sources: &str, facts: &mut Vec<crate::evidence::SettingFact>) {
    use crate::evidence::SettingFact;
    const TOKENS: [(&str, &str); 8] = [
        ("*", "value.wildcard"),
        ("'self'", "value.cspSelf"),
        ("'none'", "value.cspNone"),
        ("'unsafe-inline'", "value.cspInline"),
        ("'unsafe-eval'", "value.cspEval"),
        ("http:", "value.httpScheme"),
        ("https:", "value.httpsScheme"),
        ("data:", "value.dataScheme"),
    ];
    let mut seen = [false; TOKENS.len()];
    let mut other = false;
    for token in sources.split_ascii_whitespace() {
        if let Some(i) = TOKENS
            .iter()
            .position(|(known, _)| token.eq_ignore_ascii_case(known))
        {
            seen[i] = true;
        } else {
            other = true;
        }
    }
    if !other && !seen.contains(&true) {
        facts.push(SettingFact::new(label, "value.emptyList"));
    }
    for ((_, key), present) in TOKENS.iter().zip(seen) {
        if present {
            facts.push(SettingFact::new(label, key));
        }
    }
    if other {
        facts.push(SettingFact::new(label, "value.otherExpressions"));
    }
}
