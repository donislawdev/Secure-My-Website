//! Bounded assessment of a header policy, without observing browser requests.

use super::finding;
use crate::{Finding, Status};
use reqwest::header::HeaderMap;

const MAX_POLICY_TOKENS: usize = 32;

/// The caller has already validated the shared header byte and field limits.
pub(super) fn evaluate(headers: &HeaderMap) -> Finding {
    let mut values = headers.get_all("referrer-policy").iter();
    let Some(value) = values.next() else {
        return finding("referrer", Status::Info, "detail.referrerMissing");
    };
    // The collector does not attest to the wire order of repeated fields.
    if values.next().is_some() {
        return finding("referrer", Status::Review, "detail.referrerRepeated");
    }
    let Ok(value) = value.to_str() else {
        return finding("referrer", Status::Review, "detail.referrerUnsupported");
    };
    let mut selected = None;
    for (index, token) in value.split(',').enumerate() {
        // Empty segments count too; a recognized policy does not end the scan.
        if index >= MAX_POLICY_TOKENS {
            return finding("referrer", Status::Review, "detail.referrerLimited");
        }
        let token = token.trim_matches([' ', '\t']);
        // Deliberately restrict interpretation to canonical, unquoted tokens.
        if !token
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        {
            return finding("referrer", Status::Review, "detail.referrerUnsupported");
        }
        let policy = match token {
            "no-referrer" => (Status::Pass, "detail.referrerNoReferrer"),
            "same-origin" => (Status::Pass, "detail.referrerSameOrigin"),
            "strict-origin" => (Status::Pass, "detail.referrerStrictOrigin"),
            "strict-origin-when-cross-origin" => {
                (Status::Pass, "detail.referrerStrictOriginCrossOrigin")
            }
            "origin" => (Status::Review, "detail.referrerOrigin"),
            "origin-when-cross-origin" => (Status::Review, "detail.referrerOriginCrossOrigin"),
            "unsafe-url" => (Status::Warning, "detail.referrerUnsafeUrl"),
            "no-referrer-when-downgrade" => (Status::Warning, "detail.referrerWhenDowngrade"),
            _ => continue,
        };
        // Unknown and empty tokens leave the last recognized policy intact.
        selected = Some(policy);
    }
    let (status, detail) = selected.unwrap_or((Status::Review, "detail.referrerUnrecognized"));
    finding("referrer", status, detail)
}
