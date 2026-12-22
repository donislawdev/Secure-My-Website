//! The result of the question about the HSTS preload list, next to what the audit saw of
//! the site's own HSTS header.
//!
//! Not being on the list is no fault: the people who keep it recommend HSTS, and do not
//! recommend preloading.

use super::finding;
use crate::{
    Finding, Status,
    preload_list::{PreloadList, PreloadListEnd},
};

/// Before the question, or when the scan did not ask it.
pub(super) fn pending() -> Finding {
    finding(
        "preloadlist",
        Status::NotApplicable,
        "detail.preloadListOff",
    )
}

/// Puts the result in place. The HSTS result has to be final.
pub(crate) fn apply(findings: &mut [Finding], found: &PreloadList) {
    let header = findings
        .iter()
        .find(|finding| finding.id == "hsts")
        .map_or(Header::Unknown, |hsts| Header::of(hsts.detail_key));
    let (status, detail) = assess(&found.end, header);
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "preloadlist") {
        *slot = finding("preloadlist", status, detail);
    }
}

/// The HSTS header against what the list requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Header {
    /// Asks for the list and meets what the audit can check.
    Meets,
    /// Asks for the list without meeting the requirements.
    AsksOnly,
    /// Does not ask for the list.
    DoesNotAsk,
    /// The audit did not see it, or could not judge it.
    Unknown,
}

impl Header {
    fn of(hsts_detail: &str) -> Self {
        match hsts_detail {
            "detail.hstsPreloadReady" | "detail.hstsPreloadHeader" => Self::Meets,
            "detail.hstsPreloadRequirements"
            | "detail.hstsPreloadRedirect"
            | "detail.hstsPreloadFirstResponse" => Self::AsksOnly,
            "detail.hsts"
            | "detail.hstsShort"
            | "detail.hstsMissing"
            | "detail.hstsInvalid"
            | "detail.hstsDisabled" => Self::DoesNotAsk,
            _ => Self::Unknown,
        }
    }
}

fn assess(end: &PreloadListEnd, header: Header) -> (Status, &'static str) {
    match (end, header) {
        (
            PreloadListEnd::Listed {
                removable: true, ..
            },
            Header::AsksOnly | Header::DoesNotAsk,
        ) => (Status::Review, "detail.preloadListAtRisk"),
        (PreloadListEnd::Listed { .. }, _) => (Status::Pass, "detail.preloadList"),
        (PreloadListEnd::Leaving {}, _) => (Status::Review, "detail.preloadListLeaving"),
        (PreloadListEnd::Pending {}, _) => (Status::Info, "detail.preloadListPending"),
        (PreloadListEnd::NotListed {}, Header::Meets | Header::AsksOnly) => {
            (Status::Review, "detail.preloadListOnlyAsked")
        }
        (PreloadListEnd::NotListed {}, _) => (Status::Info, "detail.preloadListNot"),
        (PreloadListEnd::NotPublic {}, _) => (Status::NotApplicable, "detail.preloadListNotPublic"),
        (PreloadListEnd::Failed { .. }, _) => (Status::Info, "detail.preloadListNoAnswer"),
    }
}

#[cfg(test)]
mod tests {
    use super::{Header, apply, assess, pending};
    use crate::{
        Status,
        preload_list::{PreloadList, PreloadListEnd},
        rules::finding,
    };

    const HEADERS: [Header; 4] = [
        Header::Meets,
        Header::AsksOnly,
        Header::DoesNotAsk,
        Header::Unknown,
    ];

    fn listed(removable: bool) -> PreloadListEnd {
        PreloadListEnd::Listed {
            domain: "shop.dev".into(),
            removable,
        }
    }

    #[test]
    fn each_answer_is_judged_next_to_the_header() {
        let pass = (Status::Pass, "detail.preloadList");
        let at_risk = (Status::Review, "detail.preloadListAtRisk");
        let asked = (Status::Review, "detail.preloadListOnlyAsked");
        let not = (Status::Info, "detail.preloadListNot");
        let failed = PreloadListEnd::Failed {
            key: "error.timeout".into(),
        };
        for (end, expected) in [
            (listed(true), [pass, at_risk, at_risk, pass]),
            (listed(false), [pass; 4]),
            (PreloadListEnd::NotListed {}, [asked, asked, not, not]),
            (
                PreloadListEnd::Leaving {},
                [(Status::Review, "detail.preloadListLeaving"); 4],
            ),
            (
                PreloadListEnd::Pending {},
                [(Status::Info, "detail.preloadListPending"); 4],
            ),
            (
                PreloadListEnd::NotPublic {},
                [(Status::NotApplicable, "detail.preloadListNotPublic"); 4],
            ),
            (failed, [(Status::Info, "detail.preloadListNoAnswer"); 4]),
        ] {
            for (header, expected) in HEADERS.into_iter().zip(expected) {
                assert_eq!(assess(&end, header), expected, "{end:?} {header:?}");
            }
        }
    }

    #[test]
    fn the_header_is_read_from_the_result_of_the_hsts_check() {
        let mut findings = [finding("hsts", Status::Pass, "detail.hsts"), pending()];
        assert_eq!(findings[1].status, Status::NotApplicable);
        let found = PreloadList {
            host: "shop.dev".into(),
            end: listed(true),
        };
        apply(&mut findings, &found);
        assert_eq!(findings[0].detail_key, "detail.hsts");
        assert_eq!(findings[1].detail_key, "detail.preloadListAtRisk");
        // Every result of the HSTS check that says something about the header is known here.
        for detail in crate::checks::details_of("hsts") {
            let unknown = matches!(
                detail,
                "detail.hstsUncertain" | "detail.hstsLimited" | "detail.hstsHttp" | "detail.hstsIp"
            );
            assert_eq!(Header::of(detail) == Header::Unknown, unknown, "{detail}");
        }
    }
}
