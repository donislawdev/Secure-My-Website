//! The result of the security.txt check, read from the saved check.

use super::{date, finding};
use crate::{
    Finding, Status,
    security_txt::{SecurityTxt, SecurityTxtEnd},
};
use reqwest::Url;

/// RFC 9116 recommends an expiry less than a year ahead. A day more allows for
/// leap years and time zones.
const LONG_EXPIRY_SECONDS: i64 = 366 * 86_400;

/// Before the check ran: an http:// address the user entered, or no check in this run.
pub(super) fn pending(entry: &Url) -> Finding {
    let detail = if entry.scheme() == "https" {
        "detail.securityTxtNotChecked"
    } else {
        "detail.securityTxtEnteredHttp"
    };
    finding("securitytxt", Status::NotApplicable, detail)
}

/// Puts the result of the security.txt check in place.
pub(crate) fn apply(findings: &mut [Finding], found: &SecurityTxt) {
    let (status, detail) = assess(found, date::now());
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "securitytxt") {
        *slot = finding("securitytxt", status, detail);
    }
}

fn assess(found: &SecurityTxt, now: i64) -> (Status, &'static str) {
    let file = match &found.end {
        SecurityTxtEnd::Found { file } => file,
        SecurityTxtEnd::Missing {} => return (Status::Review, "detail.securityTxtMissing"),
        SecurityTxtEnd::NotText {} => return (Status::Review, "detail.securityTxtNotText"),
        SecurityTxtEnd::TooLarge {} => return (Status::Review, "detail.securityTxtTooLarge"),
        SecurityTxtEnd::OtherAddress { .. } => {
            return (Status::Review, "detail.securityTxtOtherHost");
        }
        SecurityTxtEnd::Failed { .. } => return (Status::Info, "detail.securityTxtNoAnswer"),
    };
    let expires = file
        .expires
        .as_deref()
        .and_then(date::parse_rfc3339)
        .filter(|_| file.expires_count == 1);
    if file.contact_count == 0 {
        return (Status::Warning, "detail.securityTxtNoContact");
    }
    // The contacts still work, readers only cannot tell how current they are.
    let Some(expires) = expires else {
        return (Status::Review, "detail.securityTxtNoExpires");
    };
    if expires <= now {
        (Status::Warning, "detail.securityTxtExpired")
    } else if file.canonical_count > 0 && !file.canonical_matches {
        (Status::Review, "detail.securityTxtCanonical")
    } else if file.contacts_insecure > 0 {
        (Status::Review, "detail.securityTxtContactInsecure")
    } else if expires - now > LONG_EXPIRY_SECONDS {
        (Status::Info, "detail.securityTxtLongExpiry")
    } else {
        (Status::Pass, "detail.securityTxt")
    }
}

#[cfg(test)]
mod tests {
    use super::assess;
    use crate::Status;
    use crate::security_txt::{SecurityFile, SecurityTxt, SecurityTxtEnd};

    const NOW: i64 = 1_800_000_000;

    fn found(end: SecurityTxtEnd) -> SecurityTxt {
        SecurityTxt {
            address: "https://shop.test/.well-known/security.txt".into(),
            status: Some(200),
            end,
        }
    }

    fn file(change: impl FnOnce(&mut SecurityFile)) -> SecurityTxtEnd {
        let mut file = SecurityFile {
            contacts: vec!["mailto:a@shop.test".into()],
            contact_count: 1,
            // 30 days after NOW, which is 2027-01-15T08:00:00Z.
            expires: Some("2027-02-14T08:00:00Z".into()),
            expires_count: 1,
            ..SecurityFile::default()
        };
        change(&mut file);
        SecurityTxtEnd::Found { file }
    }

    #[test]
    fn each_answer_gets_the_result_of_the_design_table() {
        let cases = [
            (file(|_| {}), Status::Pass, "detail.securityTxt"),
            (
                file(|f| f.contact_count = 0),
                Status::Warning,
                "detail.securityTxtNoContact",
            ),
            (
                file(|f| f.expires = None),
                Status::Review,
                "detail.securityTxtNoExpires",
            ),
            (
                file(|f| f.expires_count = 2),
                Status::Review,
                "detail.securityTxtNoExpires",
            ),
            (
                file(|f| f.expires = Some("2020-01-01T00:00:00Z".into())),
                Status::Warning,
                "detail.securityTxtExpired",
            ),
            (
                file(|f| f.canonical_count = 1),
                Status::Review,
                "detail.securityTxtCanonical",
            ),
            (
                file(|f| f.contacts_insecure = 1),
                Status::Review,
                "detail.securityTxtContactInsecure",
            ),
            (
                file(|f| f.expires = Some("2030-01-01T00:00:00+02:00".into())),
                Status::Info,
                "detail.securityTxtLongExpiry",
            ),
            (
                SecurityTxtEnd::Missing {},
                Status::Review,
                "detail.securityTxtMissing",
            ),
            (
                SecurityTxtEnd::NotText {},
                Status::Review,
                "detail.securityTxtNotText",
            ),
            (
                SecurityTxtEnd::TooLarge {},
                Status::Review,
                "detail.securityTxtTooLarge",
            ),
            (
                SecurityTxtEnd::OtherAddress {
                    location: "https://other.test/".into(),
                },
                Status::Review,
                "detail.securityTxtOtherHost",
            ),
            (
                SecurityTxtEnd::Failed {
                    key: "error.timeout".into(),
                },
                Status::Info,
                "detail.securityTxtNoAnswer",
            ),
        ];
        for (end, status, detail) in cases {
            let result = assess(&found(end.clone()), NOW);
            assert_eq!(result, (status, detail), "{end:?}");
        }
    }
}
