//! Bounded inspection of header-delivered frame-ancestors, not a browser emulator.

use super::{finding, single};
use crate::{Finding, Status};
use reqwest::header::HeaderMap;

const MAX_POLICIES: usize = 32;
const MAX_DIRECTIVES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameAncestors {
    Absent,
    Deny,
    SameOrigin,
    Other,
    Uncertain,
    Limited,
}

pub(super) fn evaluate(headers: &HeaderMap) -> Finding {
    let (status, detail) = match inspect(headers) {
        FrameAncestors::Deny => (Status::Pass, "detail.framingCspDeny"),
        FrameAncestors::SameOrigin => (Status::Pass, "detail.framingCspSelf"),
        FrameAncestors::Other => (Status::Review, "detail.framingCspSources"),
        FrameAncestors::Uncertain => (Status::Review, "detail.framingCspUncertain"),
        FrameAncestors::Limited => (Status::Review, "detail.framingCspLimited"),
        FrameAncestors::Absent => {
            if single(headers, "x-frame-options").is_some_and(|value| {
                value.eq_ignore_ascii_case("deny") || value.eq_ignore_ascii_case("sameorigin")
            }) {
                (Status::Pass, "detail.framing")
            } else {
                (Status::Warning, "detail.framingMissing")
            }
        }
    };
    finding("framing", status, detail)
}

/// Called only after the shared header byte/field limits have been validated.
/// No raw policy data or allocations survive this linear scan.
fn inspect(headers: &HeaderMap) -> FrameAncestors {
    let mut result = FrameAncestors::Absent;
    let mut policies = 0;
    let mut directives = 0;
    for value in headers.get_all("content-security-policy") {
        let Ok(value) = value.to_str() else {
            return FrameAncestors::Uncertain;
        };
        // Do not treat quote-containing input as simple delimiter-separated policies.
        // Quoted input is deliberately outside this small inspector's scope.
        if value.contains('"')
            || !value
                .bytes()
                .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
        {
            return FrameAncestors::Uncertain;
        }
        for policy in value.split(',') {
            policies += 1;
            if policies > MAX_POLICIES {
                return FrameAncestors::Limited;
            }
            let mut found = false;
            for directive in policy.split(';') {
                // Count empty segments too, including those after a recognized restriction.
                directives += 1;
                if directives > MAX_DIRECTIVES {
                    return FrameAncestors::Limited;
                }
                let mut tokens = directive.split_ascii_whitespace();
                let Some(name) = tokens.next() else {
                    continue;
                };
                if !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return FrameAncestors::Uncertain;
                }
                if found || !name.eq_ignore_ascii_case("frame-ancestors") {
                    continue;
                }
                found = true;
                // The first occurrence in each policy wins. Other policies only restrict it.
                let first = tokens.next();
                let only = tokens.next().is_none();
                if only && first.is_none_or(|source| source.eq_ignore_ascii_case("'none'")) {
                    result = FrameAncestors::Deny;
                } else if only && first.is_some_and(|source| source.eq_ignore_ascii_case("'self'"))
                {
                    if result != FrameAncestors::Deny {
                        result = FrameAncestors::SameOrigin;
                    }
                } else if result == FrameAncestors::Absent {
                    result = FrameAncestors::Other;
                }
            }
        }
    }
    result
}
