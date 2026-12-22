//! The results of the SPF and DMARC checks, read from the saved mail records.

use super::finding;
use crate::{
    Finding, Status,
    mail::{
        Mail, MailEnd,
        dmarc::{DmarcEnd, DmarcRecord, Policy},
        spf::{Others, SpfEnd, SpfProblem, SpfRecord},
    },
};

type Judged = (Status, &'static str);

const NO_ANSWER: Judged = (Status::Info, "detail.mailNoAnswer");

/// Before the check ran, or without it in this run.
pub(super) fn pending() -> [Finding; 2] {
    ["spf", "dmarc"].map(|id| finding(id, Status::NotApplicable, "detail.mailNotChecked"))
}

/// Puts the results of both checks in place.
pub(crate) fn apply(findings: &mut [Finding], mail: &Mail) {
    let (spf, dmarc) = assess(mail);
    for (id, (status, detail)) in [("spf", spf), ("dmarc", dmarc)] {
        if let Some(slot) = findings.iter_mut().find(|slot| slot.id == id) {
            *slot = finding(id, status, detail);
        }
    }
}

fn assess(mail: &Mail) -> (Judged, Judged) {
    match &mail.end {
        MailEnd::Asked { spf, dmarc } => (assess_spf(&mail.domain, spf), assess_dmarc(dmarc)),
        MailEnd::Shared { .. } => [(Status::NotApplicable, "detail.mailShared"); 2].into(),
        MailEnd::NotPublic {} => [(Status::NotApplicable, "detail.mailNotPublic"); 2].into(),
    }
}

fn assess_spf(domain: &str, spf: &SpfEnd) -> Judged {
    match spf {
        SpfEnd::Found { record } => assess_spf_record(record),
        SpfEnd::Broken { problem } => {
            let detail = match problem {
                SpfProblem::Several { domain: at, .. } if at == domain => "detail.spfSeveral",
                SpfProblem::Lookups {} => "detail.spfLookups",
                SpfProblem::Several { .. }
                | SpfProblem::Term { .. }
                | SpfProblem::Included { .. } => "detail.spfBroken",
            };
            (Status::Warning, detail)
        }
        SpfEnd::Missing {} => (Status::Review, "detail.spfMissing"),
        SpfEnd::NoAnswer {} => NO_ANSWER,
    }
}

fn assess_spf_record(record: &SpfRecord) -> Judged {
    match record.others {
        Some(Others::Allowed) => (Status::Warning, "detail.spfOpen"),
        Some(Others::NoOpinion) => (Status::Review, "detail.spfNeutral"),
        // What did not answer could be broken, which would undo the rest.
        _ if record.unanswered => (Status::Info, "detail.spfPartly"),
        Some(Others::Refused | Others::Suspicious) => (Status::Pass, "detail.spf"),
        // Only a saved report can leave it out without a reason.
        None => (Status::Info, "detail.spfPartly"),
    }
}

fn assess_dmarc(dmarc: &DmarcEnd) -> Judged {
    match dmarc {
        DmarcEnd::Found { record } => assess_dmarc_record(record),
        DmarcEnd::Several { .. } => (Status::Warning, "detail.dmarcSeveral"),
        DmarcEnd::Unreadable {} => (Status::Warning, "detail.dmarcUnreadable"),
        DmarcEnd::Missing {} => (Status::Review, "detail.dmarcMissing"),
        DmarcEnd::NoAnswer {} => NO_ANSWER,
    }
}

fn assess_dmarc_record(record: &DmarcRecord) -> Judged {
    match (record.policy, record.subdomains) {
        (None, _) => (Status::Warning, "detail.dmarcPolicy"),
        (Some(Policy::None), _) => (Status::Review, "detail.dmarcNone"),
        _ if record.testing => (Status::Review, "detail.dmarcTesting"),
        (_, Some(Policy::None)) => (Status::Review, "detail.dmarcSubdomains"),
        _ => (Status::Pass, "detail.dmarc"),
    }
}

#[cfg(test)]
mod tests {
    use super::assess;
    use crate::{
        Status,
        mail::{
            Mail, MailEnd,
            dmarc::{DmarcEnd, DmarcRecord, Policy},
            spf::{Others, SpfEnd, SpfProblem, SpfRecord},
        },
    };

    fn judged(spf: SpfEnd, dmarc: DmarcEnd) -> [(Status, &'static str); 2] {
        let mail = Mail {
            domain: "shop.dev".into(),
            end: MailEnd::Asked { spf, dmarc },
        };
        assert!(mail.valid(), "{mail:?}");
        assess(&mail).into()
    }

    #[test]
    fn each_spf_answer_gets_the_result_of_the_design_table() {
        let found = |others, unanswered| SpfEnd::Found {
            record: SpfRecord {
                others,
                lookups: 1,
                depends_on_message: false,
                unanswered,
            },
        };
        let several = |domain: &str| SpfEnd::Broken {
            problem: SpfProblem::Several {
                domain: domain.into(),
                count: 2,
            },
        };
        let broken = |problem| SpfEnd::Broken { problem };
        let term = SpfProblem::Term {
            domain: "shop.dev".into(),
            term: "ipv4:1".into(),
        };
        let included = SpfProblem::Included {
            domain: "mail.test".into(),
        };
        let partly = (Status::Info, "detail.spfPartly");
        for (spf, expected) in [
            (
                found(Some(Others::Refused), false),
                (Status::Pass, "detail.spf"),
            ),
            (
                found(Some(Others::Suspicious), false),
                (Status::Pass, "detail.spf"),
            ),
            (found(Some(Others::Refused), true), partly),
            (found(None, true), partly),
            (
                found(Some(Others::NoOpinion), true),
                (Status::Review, "detail.spfNeutral"),
            ),
            (
                found(Some(Others::Allowed), true),
                (Status::Warning, "detail.spfOpen"),
            ),
            (several("shop.dev"), (Status::Warning, "detail.spfSeveral")),
            (several("mail.test"), (Status::Warning, "detail.spfBroken")),
            (broken(term), (Status::Warning, "detail.spfBroken")),
            (broken(included), (Status::Warning, "detail.spfBroken")),
            (
                broken(SpfProblem::Lookups {}),
                (Status::Warning, "detail.spfLookups"),
            ),
            (SpfEnd::Missing {}, (Status::Review, "detail.spfMissing")),
            (SpfEnd::NoAnswer {}, (Status::Info, "detail.mailNoAnswer")),
        ] {
            let text = format!("{spf:?}");
            assert_eq!(judged(spf, DmarcEnd::Missing {})[0], expected, "{text}");
        }
    }

    #[test]
    fn each_dmarc_answer_gets_the_result_of_the_design_table() {
        let found = |policy, subdomains, testing| DmarcEnd::Found {
            record: DmarcRecord {
                domain: "shop.dev".into(),
                policy,
                subdomains,
                testing,
                reports: false,
            },
        };
        let (none, quarantine, reject) = (
            Some(Policy::None),
            Some(Policy::Quarantine),
            Some(Policy::Reject),
        );
        for (dmarc, expected) in [
            (found(reject, reject, false), (Status::Pass, "detail.dmarc")),
            (
                found(reject, quarantine, false),
                (Status::Pass, "detail.dmarc"),
            ),
            (
                found(quarantine, quarantine, true),
                (Status::Review, "detail.dmarcTesting"),
            ),
            (
                found(reject, none, false),
                (Status::Review, "detail.dmarcSubdomains"),
            ),
            (
                found(none, reject, true),
                (Status::Review, "detail.dmarcNone"),
            ),
            (
                found(None, None, false),
                (Status::Warning, "detail.dmarcPolicy"),
            ),
            (
                DmarcEnd::Several { count: 2 },
                (Status::Warning, "detail.dmarcSeveral"),
            ),
            (
                DmarcEnd::Unreadable {},
                (Status::Warning, "detail.dmarcUnreadable"),
            ),
            (
                DmarcEnd::Missing {},
                (Status::Review, "detail.dmarcMissing"),
            ),
            (DmarcEnd::NoAnswer {}, (Status::Info, "detail.mailNoAnswer")),
        ] {
            let text = format!("{dmarc:?}");
            assert_eq!(judged(SpfEnd::Missing {}, dmarc)[1], expected, "{text}");
        }
    }
}
