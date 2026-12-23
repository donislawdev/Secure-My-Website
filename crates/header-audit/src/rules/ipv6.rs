//! The result of the IPv6 check, read from the saved check. A site without IPv6 is told so
//! and nothing more. An address that does not work is a problem, because browsers with
//! IPv6 try it first.

use super::finding;
use crate::{
    Finding, Status,
    ipv6::{Connection, Ipv6, Ipv6End, is_on_the_internet},
};

/// Before the check ran, or without it in this run.
pub(super) fn pending() -> Finding {
    finding("ipv6", Status::NotApplicable, "detail.ipv6NotChecked")
}

/// Puts the result of the IPv6 check in place.
pub(crate) fn apply(findings: &mut [Finding], found: &Ipv6) {
    let (status, detail) = assess(&found.end);
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "ipv6") {
        *slot = finding("ipv6", status, detail);
    }
}

fn assess(end: &Ipv6End) -> (Status, &'static str) {
    match end {
        Ipv6End::Found {
            addresses,
            connection,
            ..
        } => {
            if !addresses.iter().all(is_on_the_internet) {
                return (Status::Warning, "detail.ipv6NotPublic");
            }
            match connection {
                Connection::Accepted => (Status::Pass, "detail.ipv6"),
                Connection::Failed => (Status::Review, "detail.ipv6NoConnection"),
                Connection::NotTried => (Status::Info, "detail.ipv6NotTried"),
            }
        }
        Ipv6End::Missing {} => (Status::Info, "detail.ipv6Missing"),
        Ipv6End::NoAnswer {} => (Status::Info, "detail.ipv6NoAnswer"),
        Ipv6End::NotPublic {} => (Status::NotApplicable, "detail.ipv6NoName"),
    }
}

#[cfg(test)]
mod tests {
    use super::assess;
    use crate::{
        Status,
        ipv6::{Connection, Ipv6End},
    };

    #[test]
    fn an_address_nobody_can_reach_is_worse_than_one_that_did_not_answer() {
        for (addresses, connection, status, detail) in [
            (
                &["2606:4700::1"][..],
                Connection::Accepted,
                Status::Pass,
                "ipv6",
            ),
            (
                &["2606:4700::1"],
                Connection::Failed,
                Status::Review,
                "ipv6NoConnection",
            ),
            (
                &["2606:4700::1"],
                Connection::NotTried,
                Status::Info,
                "ipv6NotTried",
            ),
            (
                &["fd00::1", "2606:4700::1"],
                Connection::Accepted,
                Status::Warning,
                "ipv6NotPublic",
            ),
        ] {
            let end = Ipv6End::Found {
                addresses: addresses.iter().map(|one| one.parse().unwrap()).collect(),
                count: crate::saved::count(addresses),
                connection,
            };
            assert_eq!(assess(&end), (status, &*format!("detail.{detail}")));
        }
    }
}
