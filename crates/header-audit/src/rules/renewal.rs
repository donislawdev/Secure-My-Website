//! How close the certificate of the final HTTPS response is to its end.
//!
//! The limits follow the certificate's own lifetime, because public lifetimes
//! keep shrinking (CA/Browser Forum Baseline Requirements 6.3.2: 200 days from
//! 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15) and ACME clients renew
//! when about a third of the lifetime is left. A quarter leaves room for a
//! renewal job that runs once or twice a day. The fixed caps keep long private
//! certificates from asking for attention years ahead.

use super::date;
use crate::{Status, certificate::CertificateSummary};

const DAY: i64 = 86_400;
const REVIEW_CAP: i64 = 30 * DAY;
const WARNING_CAP: i64 = 7 * DAY;

/// The transport result for a certificate that needs attention, or None when
/// it does not or its dates cannot be read.
pub(super) fn assess(certificate: &CertificateSummary, now: i64) -> Option<(Status, &'static str)> {
    let issued = date::parse_utc(&certificate.issued_utc)?;
    let expires = date::parse_utc(&certificate.expires_utc)?;
    classify(issued, expires, now)
}

fn classify(issued: i64, expires: i64, now: i64) -> Option<(Status, &'static str)> {
    let remaining = expires.saturating_sub(now);
    let lifetime = expires.saturating_sub(issued);
    // Without a usable lifetime only the fixed caps apply.
    let share = |part: i64| {
        if lifetime > 0 {
            lifetime / part
        } else {
            i64::MAX
        }
    };
    if remaining <= WARNING_CAP.min(share(10)) {
        Some((Status::Warning, "detail.certificateEndsSoon"))
    } else if remaining <= REVIEW_CAP.min(share(4)) {
        Some((Status::Review, "detail.certificateRenewalDue"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{DAY, assess, classify};
    use crate::{Status, certificate::CertificateSummary};

    const HOUR: i64 = 3600;
    const MINUTE: i64 = 60;
    const ISSUED: i64 = 1_773_532_800; // 2026-03-15T00:00:00Z

    fn verdict(lifetime: i64, remaining: i64) -> Option<Status> {
        let expires = ISSUED + lifetime;
        classify(ISSUED, expires, expires - remaining).map(|(status, _)| status)
    }

    #[test]
    fn limits_follow_the_lifetime_and_include_their_boundary() {
        // (lifetime, review from, warning from) as in the table of docs/17.
        let cases = [
            (398 * DAY, 30 * DAY, 7 * DAY),
            (200 * DAY, 30 * DAY, 7 * DAY),
            (3650 * DAY, 30 * DAY, 7 * DAY),
            (90 * DAY, 22 * DAY + 12 * HOUR, 7 * DAY),
            (
                47 * DAY,
                11 * DAY + 18 * HOUR,
                4 * DAY + 16 * HOUR + 48 * MINUTE,
            ),
            (6 * DAY, DAY + 12 * HOUR, 14 * HOUR + 24 * MINUTE),
        ];
        for (lifetime, review, warning) in cases {
            let days = lifetime / DAY;
            assert_eq!(verdict(lifetime, review + 1), None, "{days} days");
            assert_eq!(
                verdict(lifetime, review),
                Some(Status::Review),
                "{days} days"
            );
            assert_eq!(
                verdict(lifetime, warning + 1),
                Some(Status::Review),
                "{days} days"
            );
            assert_eq!(
                verdict(lifetime, warning),
                Some(Status::Warning),
                "{days} days"
            );
            assert_eq!(verdict(lifetime, 0), Some(Status::Warning), "{days} days");
        }
    }

    #[test]
    fn an_unusable_lifetime_or_a_past_end_still_gets_an_answer() {
        let expires = ISSUED + 90 * DAY;
        for issued in [expires, expires + DAY] {
            assert_eq!(classify(issued, expires, expires - 31 * DAY), None);
            assert_eq!(
                classify(issued, expires, expires - 30 * DAY).map(|found| found.0),
                Some(Status::Review)
            );
            assert_eq!(
                classify(issued, expires, expires - 7 * DAY).map(|found| found.0),
                Some(Status::Warning)
            );
        }
        assert_eq!(
            classify(ISSUED, expires, expires + 1),
            Some((Status::Warning, "detail.certificateEndsSoon"))
        );
        assert_eq!(classify(i64::MIN, i64::MAX, 0), None);
        assert_eq!(
            classify(i64::MAX, i64::MIN, 0).map(|found| found.0),
            Some(Status::Warning)
        );
    }

    #[test]
    fn the_report_dates_drive_the_result_and_unreadable_ones_give_none() {
        let summary = |issued: &str, expires: &str| CertificateSummary {
            issued_utc: issued.into(),
            expires_utc: expires.into(),
            issuer_common_name: None,
            issuer_organization: None,
            chain_incomplete: false,
            san_counts: None,
            san_names: Vec::new(),
        };
        let certificate = summary("2026-03-15T00:00:00Z", "2026-06-13T00:00:00Z");
        let expires = ISSUED + 90 * DAY;
        assert_eq!(assess(&certificate, expires - 23 * DAY), None);
        assert_eq!(
            assess(&certificate, expires - 20 * DAY),
            Some((Status::Review, "detail.certificateRenewalDue"))
        );
        assert_eq!(
            assess(&certificate, expires - DAY),
            Some((Status::Warning, "detail.certificateEndsSoon"))
        );
        for broken in [
            summary("2026-03-15", "2026-06-13T00:00:00Z"),
            summary("2026-03-15T00:00:00Z", "2026-02-30T00:00:00Z"),
        ] {
            assert_eq!(assess(&broken, expires - DAY), None);
        }
    }
}
