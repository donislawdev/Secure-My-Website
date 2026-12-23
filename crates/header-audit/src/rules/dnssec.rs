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

/// Algorithms servers no longer check, so they treat the domain as not signed: DSA and
/// everything with SHA-1 (RFC 8624, RFC 9905), and the old GOST (RFC 9906).
const OLD_ALGORITHMS: [u8; 5] = [3, 5, 6, 7, 12];

fn assess(end: &DnssecEnd) -> (Status, &'static str) {
    match end {
        DnssecEnd::Asked {
            parent,
            own,
            algorithms,
        } => match (parent.as_deref(), own.as_deref()) {
            (None, _) | (Some([]), None) => (Status::Info, "detail.dnssecNoAnswer"),
            (Some([]), Some([])) => (Status::Info, "detail.dnssecMissing"),
            (Some([]), Some(_)) => (Status::Review, "detail.dnssecNotLinked"),
            // The keys can be too large for a router on the way, so this proves nothing.
            (Some(_), None) => (Status::Info, "detail.dnssecPartly"),
            (Some(_), Some(_)) if algorithms.is_empty() => (Status::Warning, "detail.dnssecBroken"),
            (Some(_), Some(_)) if algorithms.iter().all(|a| OLD_ALGORITHMS.contains(a)) => {
                (Status::Review, "detail.dnssecOld")
            }
            (Some(_), Some(_)) => (Status::Pass, "detail.dnssec"),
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
        for (parent, own, algorithms, status, detail) in [
            (keys(&[7]), keys(&[7, 9]), &[13][..], Status::Pass, "dnssec"),
            (keys(&[7]), keys(&[7]), &[7], Status::Review, "dnssecOld"),
            (
                keys(&[7]),
                keys(&[7]),
                &[5, 12],
                Status::Review,
                "dnssecOld",
            ),
            // One that servers check is enough for them.
            (
                keys(&[7, 9]),
                keys(&[7, 9]),
                &[7, 8],
                Status::Pass,
                "dnssec",
            ),
            (keys(&[7]), keys(&[9]), &[], Status::Warning, "dnssecBroken"),
            // The same number with another algorithm is another key.
            (keys(&[7]), keys(&[7]), &[], Status::Warning, "dnssecBroken"),
            (keys(&[7]), keys(&[]), &[], Status::Warning, "dnssecBroken"),
            (keys(&[7]), None, &[], Status::Info, "dnssecPartly"),
            (
                keys(&[]),
                keys(&[9]),
                &[],
                Status::Review,
                "dnssecNotLinked",
            ),
            (keys(&[]), keys(&[]), &[], Status::Info, "dnssecMissing"),
            (keys(&[]), None, &[], Status::Info, "dnssecNoAnswer"),
            (None, keys(&[9]), &[], Status::Info, "dnssecNoAnswer"),
        ] {
            let end = DnssecEnd::Asked {
                parent,
                own,
                algorithms: algorithms.to_vec(),
            };
            let (found, key) = assess(&end);
            assert_eq!((found, key), (status, &*format!("detail.{detail}")));
        }
    }
}
