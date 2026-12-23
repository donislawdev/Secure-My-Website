//! The result of the DNSSEC check, read from the saved check. An unsigned domain is told
//! so and nothing more, because most domains are. Keys that do not fit are a warning,
//! because servers that check signatures then do not find the domain at all.

use super::finding;
use crate::{
    Finding, Status,
    dnssec::{Dnssec, DnssecEnd},
};

/// Before the check ran, or without it in this run.
pub(super) fn pending() -> Finding {
    finding("dnssec", Status::NotApplicable, "detail.dnssecNotChecked")
}

/// Puts the result of the DNSSEC check in place.
pub(crate) fn apply(findings: &mut [Finding], found: &Dnssec) {
    let (status, detail) = assess(&found.end);
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "dnssec") {
        *slot = finding("dnssec", status, detail);
    }
}

fn assess(end: &DnssecEnd) -> (Status, &'static str) {
    match end {
        DnssecEnd::Asked {
            parent,
            own,
            matches,
        } => match (parent.as_deref(), own.as_deref()) {
            (None, _) | (Some([]), None) => (Status::Info, "detail.dnssecNoAnswer"),
            (Some([]), Some([])) => (Status::Info, "detail.dnssecMissing"),
            (Some([]), Some(_)) => (Status::Review, "detail.dnssecNotLinked"),
            // The keys can be too large for a router on the way, so this proves nothing.
            (Some(_), None) => (Status::Info, "detail.dnssecPartly"),
            (Some(_), Some(_)) if *matches => (Status::Pass, "detail.dnssec"),
            (Some(_), Some(_)) => (Status::Warning, "detail.dnssecBroken"),
        },
        DnssecEnd::Shared { .. } => (Status::NotApplicable, "detail.dnssecShared"),
        DnssecEnd::NotPublic {} => (Status::NotApplicable, "detail.dnssecNotPublic"),
    }
}

#[cfg(test)]
mod tests {
    use super::assess;
    use crate::{Status, dnssec::DnssecEnd};

    #[test]
    fn only_keys_that_do_not_fit_are_a_warning() {
        let keys = |numbers: &[u16]| Some(numbers.to_vec());
        for (parent, own, matches, status, detail) in [
            (keys(&[7]), keys(&[7, 9]), true, Status::Pass, "dnssec"),
            (
                keys(&[7]),
                keys(&[9]),
                false,
                Status::Warning,
                "dnssecBroken",
            ),
            // The same number with another algorithm is another key.
            (
                keys(&[7]),
                keys(&[7]),
                false,
                Status::Warning,
                "dnssecBroken",
            ),
            (
                keys(&[7]),
                keys(&[]),
                false,
                Status::Warning,
                "dnssecBroken",
            ),
            (keys(&[7]), None, false, Status::Info, "dnssecPartly"),
            (
                keys(&[]),
                keys(&[9]),
                false,
                Status::Review,
                "dnssecNotLinked",
            ),
            (keys(&[]), keys(&[]), false, Status::Info, "dnssecMissing"),
            (keys(&[]), None, false, Status::Info, "dnssecNoAnswer"),
            (None, keys(&[9]), false, Status::Info, "dnssecNoAnswer"),
        ] {
            let end = DnssecEnd::Asked {
                parent,
                own,
                matches,
            };
            let (found, key) = assess(&end);
            assert_eq!((found, key), (status, &*format!("detail.{detail}")));
        }
    }
}
