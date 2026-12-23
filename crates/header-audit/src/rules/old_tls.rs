//! Old TLS versions in the result of the HTTPS check, read from the saved check.

use super::finding;
use crate::{Finding, Status, old_tls::OldTls};

/// Takes the place of a pass only, because the certificate has more to say.
pub(crate) fn apply(findings: &mut [Finding], found: OldTls) {
    if found.accepted()
        && let Some(slot) = findings
            .iter_mut()
            .find(|slot| slot.id == "https" && slot.status == Status::Pass)
    {
        *slot = finding("https", Status::Review, "detail.httpsOldTls");
    }
}

#[cfg(test)]
mod tests {
    use super::{apply, finding};
    use crate::{
        Status,
        old_tls::{
            OldTls,
            OldTlsAnswer::{Accepted, Refused, Unknown},
        },
    };

    #[test]
    fn only_an_accepted_version_changes_a_pass() {
        let pass = (Status::Pass, "detail.https");
        let due = (Status::Review, "detail.certificateRenewalDue");
        let old = (Status::Review, "detail.httpsOldTls");
        for (before, tls11, tls10, after) in [
            (pass, Accepted, Accepted, old),
            (pass, Refused, Accepted, old),
            (pass, Accepted, Unknown, old),
            (pass, Refused, Refused, pass),
            (pass, Unknown, Unknown, pass),
            (due, Accepted, Accepted, due),
        ] {
            let mut findings = [
                finding("https", before.0, before.1),
                finding("hsts", Status::Pass, "detail.hsts"),
            ];
            apply(&mut findings, OldTls { tls11, tls10 });
            assert_eq!((findings[0].status, findings[0].detail_key), after);
            assert_eq!(findings[1].detail_key, "detail.hsts");
        }
    }
}
