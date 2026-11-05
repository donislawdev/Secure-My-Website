use super::{
    csp::{FrameAncestors, Inspection, Issue},
    finding, single,
};
use crate::{Finding, Status};
use reqwest::header::HeaderMap;
pub(super) fn evaluate(headers: &HeaderMap, inspection: Result<Inspection, Issue>) -> Finding {
    let (status, detail) = match inspection.map(|value| value.frames) {
        Ok(FrameAncestors::Deny) => (Status::Pass, "detail.framingCspDeny"),
        Ok(FrameAncestors::SameOrigin) => (Status::Pass, "detail.framingCspSelf"),
        Ok(FrameAncestors::Other) => (Status::Review, "detail.framingCspSources"),
        Err(Issue::Uncertain) => (Status::Review, "detail.framingCspUncertain"),
        Err(Issue::Limited) => (Status::Review, "detail.framingCspLimited"),
        Ok(FrameAncestors::Absent) => {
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
