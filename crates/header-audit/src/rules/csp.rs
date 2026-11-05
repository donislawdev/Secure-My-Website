//! One bounded scan for script declarations and frame-ancestors.
//! This is not a browser policy evaluator or a full source-expression validator.

use super::finding;
use crate::{Finding, Status};
use reqwest::header::HeaderMap;

const MAX_POLICIES: usize = 32;
const MAX_DIRECTIVES: usize = 128;
const DIRECTIVES: [&str; 5] = [
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "frame-ancestors",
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
    script_detail: &'static str,
}

impl Inspection {
    pub(super) const EMPTY: Self = Self {
        frames: FrameAncestors::Absent,
        script_detail: "detail.cspEmpty",
    };
}

pub(super) fn evaluate(headers: &HeaderMap, inspection: Result<Inspection, Issue>) -> Finding {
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
pub(super) fn inspect(headers: &HeaderMap) -> Result<Inspection, Issue> {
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
                for (index, known) in DIRECTIVES.iter().enumerate() {
                    if name.eq_ignore_ascii_case(known) {
                        // Empty is still present. The first directive wins.
                        sources[index].get_or_insert(value);
                        break;
                    }
                }
            }
            if nonempty {
                nonempty_policies += 1;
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

fn script_detail(sources: &[Option<&str>; 5]) -> &'static str {
    let [default_src, script_src, script_src_elem, script_src_attr, _] = *sources;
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
