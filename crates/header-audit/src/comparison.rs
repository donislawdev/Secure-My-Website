//! Manual comparison of two validated reports, and the baseline rule for new warnings.

use crate::{
    Finding, Report, Status,
    auth::RequestAuthentication,
    import::ImportError,
    scan::{ScanEntry, ScanRun},
};
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_version: Option<crate::protocol::HttpVersion>,
    pub origin: String,
    pub authentication: RequestAuthentication,
    pub http_status: u16,
    pub redirects_followed: usize,
    pub redirect_stopped: bool,
}

impl From<&Report> for ResponseContext {
    fn from(report: &Report) -> Self {
        Self {
            http_version: report.http_version,
            origin: report.origin.clone(),
            authentication: report.authentication,
            http_status: report.http_status,
            redirects_followed: report.redirects_followed,
            redirect_stopped: report.redirect_stopped,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingChange {
    pub first: Finding,
    pub second: Finding,
    /// The second report warns where the first had no warning with the same explanation.
    pub new_warning: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportComparison {
    pub first: ResponseContext,
    pub second: ResponseContext,
    pub context_differs: bool,
    /// How many checks were compared, the same for both reports.
    pub compared: usize,
    /// Checks that differ, in the first report's order.
    pub changes: Vec<FindingChange>,
    pub new_warnings: usize,
    /// Warnings in the second report that the first already had with the same explanation.
    pub repeated_warnings: usize,
}

/// A warning is new unless the earlier report warned about the same check for the same
/// reason. A different explanation is a different problem.
fn is_new_warning(earlier: &Finding, later: &Finding) -> bool {
    later.status == Status::Warning
        && !(earlier.status == Status::Warning && earlier.detail_key == later.detail_key)
}

/// Inputs come from an audit or the schema 3 reader, which both hold every known check ID
/// once. Matching by ID preserves the first report's order without treating reordering as a
/// change. Put the baseline first so that "new" means new in the second report.
pub fn compare(first: &Report, second: &Report) -> Result<ReportComparison, ImportError> {
    if first.findings.len() != second.findings.len() {
        return Err(ImportError::Invalid);
    }
    let mut changes = Vec::new();
    let mut repeated_warnings = 0;
    for a in &first.findings {
        let b = second
            .findings
            .iter()
            .find(|b| b.id == a.id)
            .ok_or(ImportError::Invalid)?;
        let new_warning = is_new_warning(a, b);
        if b.status == Status::Warning && !new_warning {
            repeated_warnings += 1;
        }
        if a != b {
            changes.push(FindingChange {
                first: a.clone(),
                second: b.clone(),
                new_warning,
            });
        }
    }
    let new_warnings = changes.iter().filter(|c| c.new_warning).count();
    let first_context = ResponseContext::from(first);
    let second_context = ResponseContext::from(second);
    Ok(ReportComparison {
        context_differs: first_context != second_context,
        first: first_context,
        second: second_context,
        compared: first.findings.len(),
        changes,
        new_warnings,
        repeated_warnings,
    })
}

/// One side of a compared address.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySide {
    pub address: String,
    /// Why this side has no report for the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<&'static str>,
}

impl From<&ScanEntry> for EntrySide {
    fn from(entry: &ScanEntry) -> Self {
        Self {
            address: entry.address.clone(),
            failure: entry.failure().map(|failure| failure.key),
        }
    }
}

/// One address of two compared scans.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryComparison {
    /// Absent when only the second scan lists the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<EntrySide>,
    /// Absent when only the first scan lists the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second: Option<EntrySide>,
    /// Present when both sides have a report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reports: Option<ReportComparison>,
    /// Warnings of a second report that has no first report to compare with. All are new.
    pub unmatched_warnings: Vec<Finding>,
    pub new_warnings: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanComparison {
    /// The first scan's addresses in its order, then addresses only the second lists.
    pub entries: Vec<EntryComparison>,
    pub new_warnings: usize,
    pub repeated_warnings: usize,
}

/// Two scans of one address each are compared directly, whatever their addresses, so a
/// page can be compared across environments. Otherwise addresses are matched exactly.
/// An address the first scan has no report for counts every warning of the second as new.
pub fn compare_scans(first: &ScanRun, second: &ScanRun) -> Result<ScanComparison, ImportError> {
    let pairs: Vec<(Option<&ScanEntry>, Option<&ScanEntry>)> =
        if let ([a], [b]) = (first.entries.as_slice(), second.entries.as_slice()) {
            vec![(Some(a), Some(b))]
        } else {
            let matching = |entries: &'_ [ScanEntry], address: &str| {
                entries.iter().position(|entry| entry.address == address)
            };
            first
                .entries
                .iter()
                .map(|a| {
                    (
                        Some(a),
                        matching(&second.entries, &a.address).map(|i| &second.entries[i]),
                    )
                })
                .chain(
                    second
                        .entries
                        .iter()
                        .filter(|b| matching(&first.entries, &b.address).is_none())
                        .map(|b| (None, Some(b))),
                )
                .collect()
        };
    let mut entries = Vec::with_capacity(pairs.len());
    let (mut new_warnings, mut repeated_warnings) = (0, 0);
    for (a, b) in pairs {
        let first_report = a.and_then(ScanEntry::report);
        let second_report = b.and_then(ScanEntry::report);
        let reports = match (first_report, second_report) {
            (Some(one), Some(two)) => Some(compare(one, two)?),
            _ => None,
        };
        let unmatched_warnings: Vec<Finding> = match (first_report, second_report) {
            (None, Some(two)) => two
                .findings
                .iter()
                .filter(|finding| finding.status == Status::Warning)
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        let entry_new = reports.as_ref().map_or(0, |r| r.new_warnings) + unmatched_warnings.len();
        new_warnings += entry_new;
        repeated_warnings += reports.as_ref().map_or(0, |r| r.repeated_warnings);
        entries.push(EntryComparison {
            first: a.map(EntrySide::from),
            second: b.map(EntrySide::from),
            reports,
            unmatched_warnings,
            new_warnings: entry_new,
        });
    }
    Ok(ScanComparison {
        entries,
        new_warnings,
        repeated_warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &'static str, status: Status, detail_key: &'static str) -> Finding {
        Finding {
            id,
            status,
            title_key: "check.https",
            detail_key,
            guidance_key: "guidance.https",
        }
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            settings: Default::default(),
            http_version: None,
            http3_probe: crate::protocol::Http3Probe::NotTested,
            authentication: RequestAuthentication::None,
            origin: "https://example.test".into(),
            http_status: 200,
            redirects_followed: 0,
            redirect_stopped: false,
            header_count: 0,
            elapsed_ms: 1,
            findings,
        }
    }

    #[test]
    fn only_a_warning_with_a_new_explanation_counts_as_new() {
        use Status::*;
        let w = |id, detail| finding(id, Warning, detail);
        let baseline = report(vec![
            w("a", "detail.same"),
            w("b", "detail.old"),
            finding("c", Pass, "detail.ok"),
            finding("d", NotApplicable, "detail.cookiesNone"),
            w("e", "detail.fixed"),
            finding("f", Review, "detail.look"),
        ]);
        let mut current = report(vec![
            finding("f", Warning, "detail.look"),
            w("e", "detail.fixed"),
            w("d", "detail.cookiesRejected"),
            w("c", "detail.broken"),
            w("b", "detail.other"),
            w("a", "detail.same"),
        ]);
        current.findings[1].status = Pass;
        current.findings[5].guidance_key = "guidance.changed";
        let result = compare(&baseline, &current).unwrap();
        let flagged: Vec<_> = result
            .changes
            .iter()
            .map(|c| (c.first.id, c.new_warning))
            .collect();
        assert_eq!(
            flagged,
            [
                ("a", false),
                ("b", true),
                ("c", true),
                ("d", true),
                ("e", false),
                ("f", true)
            ]
        );
        assert_eq!((result.compared, result.new_warnings), (6, 4));
        assert_eq!(result.repeated_warnings, 1);
        assert!(!result.context_differs);
        let same = compare(&baseline, &baseline).unwrap();
        assert!(same.changes.is_empty());
        assert_eq!((same.new_warnings, same.repeated_warnings), (0, 3));
    }

    #[test]
    fn reports_with_different_checks_are_not_compared() {
        let one = report(vec![finding("a", Status::Pass, "detail.ok")]);
        let other = report(vec![finding("b", Status::Pass, "detail.ok")]);
        let longer = report(vec![
            finding("a", Status::Pass, "detail.ok"),
            finding("b", Status::Pass, "detail.ok"),
        ]);
        for (first, second) in [(&one, &other), (&one, &longer), (&longer, &one)] {
            assert!(matches!(compare(first, second), Err(ImportError::Invalid)));
        }
    }

    fn scan(entries: Vec<(&str, Option<Report>)>) -> ScanRun {
        ScanRun {
            schema_version: crate::scan::SCHEMA_VERSION,
            authentication: RequestAuthentication::None,
            entries: entries
                .into_iter()
                .map(|(address, report)| ScanEntry {
                    address: address.into(),
                    outcome: match report {
                        Some(report) => crate::scan::ScanOutcome::Report(Box::new(report)),
                        None => crate::scan::ScanOutcome::Failure(crate::InspectionFailure::from(
                            "error.timeout",
                        )),
                    },
                })
                .collect(),
        }
    }

    #[test]
    fn two_scans_of_one_address_are_compared_whatever_their_addresses() {
        let staging = scan(vec![(
            "https://staging.shop.test/",
            Some(report(vec![finding("a", Status::Pass, "detail.ok")])),
        )]);
        let production = scan(vec![(
            "https://shop.test/",
            Some(report(vec![finding("a", Status::Warning, "detail.bad")])),
        )]);
        let result = compare_scans(&staging, &production).unwrap();
        assert_eq!(result.entries.len(), 1);
        let entry = &result.entries[0];
        assert_eq!(
            entry.first.as_ref().unwrap().address,
            "https://staging.shop.test/"
        );
        assert_eq!(entry.second.as_ref().unwrap().address, "https://shop.test/");
        assert_eq!(entry.reports.as_ref().unwrap().changes.len(), 1);
        assert_eq!((result.new_warnings, entry.new_warnings), (1, 1));
    }

    #[test]
    fn several_addresses_are_matched_exactly_and_unmatched_warnings_are_new() {
        use Status::*;
        let w = |detail| {
            report(vec![
                finding("a", Warning, detail),
                finding("b", Pass, "detail.ok"),
            ])
        };
        let baseline = scan(vec![
            ("https://shop.test/", Some(w("detail.same"))),
            ("https://shop.test/gone", Some(w("detail.same"))),
            ("https://shop.test/was-down", None),
            ("https://shop.test/now-down", Some(w("detail.same"))),
        ]);
        let current = scan(vec![
            ("https://shop.test/new", Some(w("detail.same"))),
            ("https://shop.test/now-down", None),
            ("https://shop.test/was-down", Some(w("detail.same"))),
            ("https://shop.test/", Some(w("detail.other"))),
        ]);
        let result = compare_scans(&baseline, &current).unwrap();
        let summary: Vec<_> = result
            .entries
            .iter()
            .map(|e| {
                (
                    e.first.as_ref().map(|s| (s.address.as_str(), s.failure)),
                    e.second.as_ref().map(|s| (s.address.as_str(), s.failure)),
                    e.reports.is_some(),
                    e.unmatched_warnings.len(),
                    e.new_warnings,
                )
            })
            .collect();
        let down = Some("error.timeout");
        assert_eq!(
            summary,
            [
                // A different explanation for the same check is a new warning.
                (
                    Some(("https://shop.test/", None)),
                    Some(("https://shop.test/", None)),
                    true,
                    0,
                    1
                ),
                (Some(("https://shop.test/gone", None)), None, false, 0, 0),
                // Nothing was known before, so every warning is new.
                (
                    Some(("https://shop.test/was-down", down)),
                    Some(("https://shop.test/was-down", None)),
                    false,
                    1,
                    1
                ),
                (
                    Some(("https://shop.test/now-down", None)),
                    Some(("https://shop.test/now-down", down)),
                    false,
                    0,
                    0
                ),
                (None, Some(("https://shop.test/new", None)), false, 1, 1),
            ]
        );
        assert_eq!((result.new_warnings, result.repeated_warnings), (3, 0));
        let same = compare_scans(&current, &current).unwrap();
        assert_eq!((same.new_warnings, same.repeated_warnings), (0, 3));
    }
}
