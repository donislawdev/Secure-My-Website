use super::{
    csp::{FrameAncestors, Inspection, Issue},
    finding, single,
};
use crate::{Finding, Status};
use reqwest::header::HeaderMap;
pub(super) fn evaluate(
    headers: &HeaderMap,
    inspection: Result<Inspection, Issue>,
    settings: &mut crate::ObservedSettings,
) -> Finding {
    let (status, detail) = match inspection.map(|value| value.frames) {
        Ok(FrameAncestors::Deny) => (Status::Pass, "detail.framingCspDeny"),
        Ok(FrameAncestors::SameOrigin) => (Status::Pass, "detail.framingCspSelf"),
        Ok(FrameAncestors::Other) => (Status::Review, "detail.framingCspSources"),
        Err(Issue::Uncertain) => (Status::Review, "detail.framingCspUncertain"),
        Err(Issue::Limited) => (Status::Review, "detail.framingCspLimited"),
        Ok(FrameAncestors::Absent) => match single(headers, "x-frame-options") {
            Some(v) if v.eq_ignore_ascii_case("deny") => {
                settings.framing = Some("observed.xfoDeny");
                (Status::Pass, "detail.framing")
            }
            Some(v) if v.eq_ignore_ascii_case("sameorigin") => {
                settings.framing = Some("observed.xfoSameOrigin");
                (Status::Pass, "detail.framing")
            }
            _ => (Status::Warning, "detail.framingMissing"),
        },
    };
    finding("framing", status, detail)
}
