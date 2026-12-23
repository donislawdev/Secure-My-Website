//! The result of the MTA-STS check, read from the saved check. A domain without MTA-STS
//! is told so and nothing more, because few domains have it. One that has it and has it
//! wrong gets a warning, because its owner counts on it.

use super::finding;
use crate::{
    Finding, Status,
    mta_sts::{FileProblem, Mode, MtaSts, MtaStsEnd, Policy},
};

type Judged = (Status, &'static str);

/// Before the check ran, or without it in this run.
pub(super) fn pending() -> Finding {
    finding("mtasts", Status::NotApplicable, "detail.mailNotChecked")
}

/// Puts the result of the MTA-STS check in place.
pub(crate) fn apply(findings: &mut [Finding], found: &MtaSts) {
    let (status, detail) = assess(&found.end);
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "mtasts") {
        *slot = finding("mtasts", status, detail);
    }
}

fn assess(end: &MtaStsEnd) -> Judged {
    match end {
        MtaStsEnd::Policy { policy } => assess_policy(policy),
        MtaStsEnd::BadFile {
            problem: FileProblem::Field { .. },
        } => (Status::Warning, "detail.mtaStsUnreadable"),
        MtaStsEnd::BadFile { .. } => (Status::Warning, "detail.mtaStsNoFile"),
        MtaStsEnd::BadRecord { .. } => (Status::Warning, "detail.mtaStsRecord"),
        MtaStsEnd::Missing {} => (Status::Info, "detail.mtaStsMissing"),
        MtaStsEnd::NoMail {} => (Status::NotApplicable, "detail.mtaStsNoMail"),
        MtaStsEnd::NoAnswer {} => (Status::Info, "detail.mailNoAnswer"),
        MtaStsEnd::Shared { .. } => (Status::NotApplicable, "detail.mailShared"),
        MtaStsEnd::NotPublic {} => (Status::NotApplicable, "detail.mailNotPublic"),
    }
}

const fn assess_policy(policy: &Policy) -> Judged {
    let all_named = policy.left_out_count == 0;
    match policy.mode {
        Mode::Enforce if !all_named => (Status::Warning, "detail.mtaStsBlocked"),
        Mode::Testing if !all_named => (Status::Review, "detail.mtaStsTestingLeavesOut"),
        Mode::Testing => (Status::Review, "detail.mtaStsTesting"),
        Mode::Enforce if !policy.lasts() => (Status::Review, "detail.mtaStsLifetime"),
        Mode::Enforce => (Status::Pass, "detail.mtaSts"),
        Mode::None => (Status::Info, "detail.mtaStsOff"),
    }
}

#[cfg(test)]
mod tests {
    use super::assess;
    use crate::{
        Status,
        mta_sts::{Field, FileProblem, Mode, MtaStsEnd, Policy, RecordProblem},
    };

    fn policy(mode: Mode, max_age_seconds: u64, left_out: &[&str]) -> MtaStsEnd {
        MtaStsEnd::Policy {
            policy: Policy {
                mode,
                max_age_seconds,
                left_out: left_out.iter().map(|name| (*name).to_owned()).collect(),
                left_out_count: crate::saved::count(left_out),
            },
        }
    }

    #[test]
    fn a_policy_warns_when_it_stops_mail_and_only_tells_when_it_is_off() {
        const WEEK: u64 = 604_800;
        let lost = ["mail.shop.dev"];
        for (mode, age, left_out, status, detail) in [
            (Mode::Enforce, WEEK, &[][..], Status::Pass, "mtaSts"),
            (Mode::Enforce, 86_400, &[], Status::Pass, "mtaSts"),
            (Mode::Enforce, 86_399, &[], Status::Review, "mtaStsLifetime"),
            (
                Mode::Enforce,
                31_557_601,
                &[],
                Status::Review,
                "mtaStsLifetime",
            ),
            // Mail that does not arrive is worse than a short lifetime.
            (Mode::Enforce, 60, &lost, Status::Warning, "mtaStsBlocked"),
            (Mode::Testing, WEEK, &[], Status::Review, "mtaStsTesting"),
            (
                Mode::Testing,
                60,
                &lost,
                Status::Review,
                "mtaStsTestingLeavesOut",
            ),
            (Mode::None, 60, &[], Status::Info, "mtaStsOff"),
        ] {
            let expected = (status, format!("detail.{detail}"));
            let (status, detail) = assess(&policy(mode, age, left_out));
            assert_eq!((status, detail.to_owned()), expected);
        }
    }

    #[test]
    fn a_policy_senders_cannot_use_is_a_warning_and_none_at_all_is_not() {
        let file = |problem| MtaStsEnd::BadFile { problem };
        for (end, status, detail) in [
            (
                file(FileProblem::Status { status: 404 }),
                Status::Warning,
                "detail.mtaStsNoFile",
            ),
            (
                file(FileProblem::Field { field: Field::Mx }),
                Status::Warning,
                "detail.mtaStsUnreadable",
            ),
            (
                MtaStsEnd::BadRecord {
                    problem: RecordProblem::Several { count: 2 },
                },
                Status::Warning,
                "detail.mtaStsRecord",
            ),
            (MtaStsEnd::Missing {}, Status::Info, "detail.mtaStsMissing"),
            (
                MtaStsEnd::NoMail {},
                Status::NotApplicable,
                "detail.mtaStsNoMail",
            ),
            (MtaStsEnd::NoAnswer {}, Status::Info, "detail.mailNoAnswer"),
        ] {
            assert_eq!(assess(&end), (status, detail), "{end:?}");
        }
    }
}
