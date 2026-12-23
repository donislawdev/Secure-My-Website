//! The result of the CAA check, read from the saved check and the certificate in use.

mod authorities;

use super::finding;
use crate::{
    Finding, Status,
    caa::{Caa, CaaEnd, CaaRecords, Issuers},
    certificate::CertificateSummary,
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
pub(crate) fn apply(
    findings: &mut [Finding],
    found: &Caa,
    certificate: Option<&CertificateSummary>,
) {
    let (mut status, mut detail) = assess(&found.end);
    if status == Status::Pass
        && let CaaEnd::Found { records } = &found.end
        && certificate.is_some_and(|current| leaves_out(records, &found.host, current))
    {
        (status, detail) = (Status::Review, "detail.caaOtherIssuer");
    }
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

/// Whether the records do not allow the authority that signed the certificate in use, so
/// it could not sign the next one. Anything not known for sure is not said.
fn leaves_out(records: &CaaRecords, host: &str, current: &CertificateSummary) -> bool {
    let Some(domains) = current
        .issuer_organization
        .as_deref()
        .and_then(authorities::domains)
    else {
        return false;
    };
    let named = |name: &str| {
        current
            .san_names
            .iter()
            .any(|san| san.eq_ignore_ascii_case(name))
    };
    let wildcard = host
        .split_once('.')
        .map(|(_, parent)| format!("*.{parent}"));
    let issuers = if named(host) {
        records.issue.as_ref()
    } else if wildcard.is_some_and(|name| named(&name)) && records.domain != host {
        // For *.example.com an authority reads the records of example.com and above, never
        // those of the host.
        records.issue_wildcard.as_ref().or(records.issue.as_ref())
    } else {
        None
    };
    issuers.is_some_and(|issuers| {
        usize::try_from(issuers.count).is_ok_and(|count| count == issuers.names.len())
            && !issuers.names.iter().any(|name| domains.contains(name))
    })
}

#[cfg(test)]
mod tests {
    use super::{assess, leaves_out};
    use crate::Status;
    use crate::caa::{CaaEnd, CaaRecords, Issuers};
    use crate::certificate::CertificateSummary;

    #[test]
    fn an_authority_the_records_leave_out_cannot_renew_the_certificate() {
        let certificate = |organization: &str, names: &[&str]| CertificateSummary {
            issued_utc: "2026-10-01T00:00:00Z".into(),
            expires_utc: "2026-12-30T00:00:00Z".into(),
            issuer_common_name: None,
            issuer_organization: Some(organization.into()),
            chain_incomplete: false,
            san_counts: None,
            san_names: names.iter().map(|name| (*name).to_owned()).collect(),
        };
        let ours = &["shop.example.com"][..];
        let wildcard = &["example.com", "*.example.com"][..];
        let encrypt = "Let's Encrypt";
        let at = |domain: &str, issue, issue_wildcard| CaaRecords {
            domain: domain.into(),
            ..found(issue, issue_wildcard)
        };
        let google = || naming(&["pki.goog"]);
        let allowed = || naming(&["pki.goog", "letsencrypt.org"]);
        let cut_short = Some(Issuers {
            count: 11,
            ..google().unwrap()
        });
        for (records, organization, names, expected) in [
            (at("example.com", google(), None), encrypt, ours, true),
            (at("shop.example.com", google(), None), encrypt, ours, true),
            (at("example.com", allowed(), None), encrypt, ours, false),
            // A wildcard certificate follows the records for wildcards when there are any.
            (at("example.com", google(), None), encrypt, wildcard, true),
            (
                at("example.com", google(), allowed()),
                encrypt,
                wildcard,
                false,
            ),
            (
                at("example.com", allowed(), naming(&[])),
                encrypt,
                wildcard,
                true,
            ),
            (
                at("example.com", allowed(), naming(&[])),
                encrypt,
                ours,
                false,
            ),
            // The records of the host say nothing about *.example.com.
            (
                at("shop.example.com", google(), None),
                encrypt,
                wildcard,
                false,
            ),
            // Not known: the authority, the rest of the list, the name in the certificate.
            (
                at("example.com", google(), None),
                "Example Office",
                ours,
                false,
            ),
            (at("example.com", cut_short, None), encrypt, ours, false),
            (
                at("example.com", google(), None),
                encrypt,
                &["other.test"],
                false,
            ),
        ] {
            let current = certificate(organization, names);
            assert_eq!(
                leaves_out(&records, "shop.example.com", &current),
                expected,
                "{records:?} {names:?}"
            );
        }
    }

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
