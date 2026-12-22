//! The result of the CAA check, read from the saved check.

use super::finding;
use crate::{
    Finding, Status,
    caa::{Caa, CaaEnd, CaaRecords, Issuers},
};
use reqwest::Url;

/// Before the check ran: an http:// address the user entered, or no check in this run.
pub(super) fn pending(entry: &Url) -> Finding {
    let detail = if entry.scheme() == "https" {
        "detail.caaNotChecked"
    } else {
        "detail.caaEnteredHttp"
    };
    finding("caa", Status::NotApplicable, detail)
}

/// Puts the result of the CAA check in place.
pub(crate) fn apply(findings: &mut [Finding], found: &Caa) {
    let (status, detail) = assess(&found.end);
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "caa") {
        *slot = finding("caa", status, detail);
    }
}

fn assess(end: &CaaEnd) -> (Status, &'static str) {
    match end {
        CaaEnd::Found { records } => assess_records(records),
        CaaEnd::Missing {} => (Status::Review, "detail.caaMissing"),
        CaaEnd::NotPublic {} => (Status::NotApplicable, "detail.caaNotPublic"),
        CaaEnd::NoAnswer {} => (Status::Info, "detail.caaNoAnswer"),
    }
}

fn assess_records(records: &CaaRecords) -> (Status, &'static str) {
    let nobody = |issuers: &Issuers| issuers.names.is_empty();
    // Somebody meant to name an authority, and no authority can tell which.
    if records.unreadable() > 0 {
        return (Status::Warning, "detail.caaUnreadable");
    }
    if records.unknown_critical {
        return (Status::Review, "detail.caaNobody");
    }
    match (&records.issue, &records.issue_wildcard) {
        // issuewild alone leaves ordinary certificates to everyone.
        (None, _) => (Status::Review, "detail.caaNoLimit"),
        (Some(issue), wildcard) if nobody(issue) && wildcard.as_ref().is_none_or(nobody) => {
            (Status::Review, "detail.caaNobody")
        }
        (Some(_), _) => (Status::Pass, "detail.caa"),
    }
}

#[cfg(test)]
mod tests {
    use super::assess;
    use crate::Status;
    use crate::caa::{CaaEnd, CaaRecords, Issuers};

    fn naming(names: &[&str]) -> Option<Issuers> {
        Some(Issuers {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            count: u32::try_from(names.len()).unwrap(),
            ..Issuers::default()
        })
    }

    fn found(issue: Option<Issuers>, issue_wildcard: Option<Issuers>) -> CaaRecords {
        CaaRecords {
            domain: "example.com".into(),
            issue,
            issue_wildcard,
            unknown_critical: false,
        }
    }

    #[test]
    fn each_answer_gets_the_result_of_the_design_table() {
        let ca = || naming(&["ca.test"]);
        let nobody = || naming(&[]);
        let unreadable = || {
            Some(Issuers {
                unreadable: 1,
                ..ca().unwrap()
            })
        };
        let critical = CaaRecords {
            unknown_critical: true,
            ..found(ca(), None)
        };
        let pass = (Status::Pass, "detail.caa");
        let stopped = (Status::Review, "detail.caaNobody");
        let open = (Status::Review, "detail.caaNoLimit");
        let broken = (Status::Warning, "detail.caaUnreadable");
        for (records, expected) in [
            (found(ca(), None), pass),
            (found(ca(), nobody()), pass),
            (found(nobody(), ca()), pass),
            (found(nobody(), None), stopped),
            (found(nobody(), nobody()), stopped),
            (critical, stopped),
            (found(None, None), open),
            (found(None, ca()), open),
            (found(unreadable(), None), broken),
            (found(ca(), unreadable()), broken),
        ] {
            let end = CaaEnd::Found { records };
            assert_eq!(assess(&end), expected, "{end:?}");
        }
        for (end, expected) in [
            (CaaEnd::Missing {}, (Status::Review, "detail.caaMissing")),
            (
                CaaEnd::NotPublic {},
                (Status::NotApplicable, "detail.caaNotPublic"),
            ),
            (CaaEnd::NoAnswer {}, (Status::Info, "detail.caaNoAnswer")),
        ] {
            assert_eq!(assess(&end), expected, "{end:?}");
        }
    }
}
