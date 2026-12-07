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
    let xfo = single(headers, "x-frame-options");
    let xfo_key = match xfo {
        Some(v) if v.eq_ignore_ascii_case("deny") => "value.deny",
        Some(v) if v.eq_ignore_ascii_case("sameorigin") => "value.sameOrigin",
        _ if headers.get_all("x-frame-options").iter().nth(1).is_some() => "value.repeatedXfo",
        _ if headers.contains_key("x-frame-options") => "value.unsupportedXfo",
        _ => "value.undeclared",
    };
    settings.facts.push(crate::evidence::SettingFact::new(
        "fact.framing.xfo",
        xfo_key,
    ));
    if let Ok(policy) = inspection
        && policy.single_policy
        && matches!(
            (policy.frames, xfo_key),
            (FrameAncestors::Deny, "value.sameOrigin") | (FrameAncestors::SameOrigin, "value.deny")
        )
    {
        settings.facts.push(crate::evidence::SettingFact::new(
            "fact.framing.compatibility",
            "value.framingDifferent",
        ));
    }
    let (status, detail) = match inspection.map(|value| value.frames) {
        Ok(FrameAncestors::Deny) => (Status::Pass, "detail.framingCspDeny"),
        Ok(FrameAncestors::SameOrigin) => (Status::Pass, "detail.framingCspSelf"),
        Ok(FrameAncestors::Listed) => (Status::Pass, "detail.framingCspSources"),
        // frame-ancestors takes precedence over X-Frame-Options, so `*` leaves the
        // page open to embedding even when X-Frame-Options says otherwise.
        Ok(FrameAncestors::Any) => (Status::Warning, "detail.framingCspAny"),
        Err(Issue::Uncertain) => (Status::Review, "detail.framingCspUncertain"),
        Err(Issue::Limited) => (Status::Review, "detail.framingCspLimited"),
        Ok(FrameAncestors::Absent) => match xfo {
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
