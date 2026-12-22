//! Checks whose result is not the same on every address of a scan.
//!
//! A view of the scan, never saved: each renderer derives it again. A difference
//! means the result falls into more than one of the groups the counters show, so
//! information and not applicable count as one. The desktop window mirrors this in
//! apps/desktop/src/audit/differences.ts, and both run the cases in
//! tests/fixtures/scan-differences.json.

use super::{Group, groups, priority};
use crate::{
    Report, check_ids,
    scan::ScanRun,
    text::{Language, fill},
};
use std::collections::BTreeMap;

/// Checks that differ from page to page on purpose: only some pages set cookies,
/// private pages are cached differently, and an API answers other sites.
const PAGE_SPECIFIC: [&str; 3] = ["cors", "cookies", "cache"];

/// One group of a differing check and the addresses whose result is in it.
pub(crate) struct Placed<'a> {
    pub group: Group<'a>,
    /// Positions in the scan's list of addresses, counted from 1.
    pub positions: Vec<usize>,
}

pub(crate) struct Difference<'a> {
    pub title_key: &'static str,
    /// The groups that hold the check, in the order of the statuses.
    pub groups: Vec<Placed<'a>>,
}

/// The differing checks, the worst group first and then in the order of the audit.
/// None when fewer than two addresses have a report, so nothing can be compared.
pub(crate) fn differences(scan: &ScanRun) -> Option<Vec<Difference<'_>>> {
    let reports: Vec<(usize, &Report)> = scan
        .entries
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| Some((index + 1, entry.report()?)))
        .collect();
    if reports.len() < 2 {
        return None;
    }
    let mut found = Vec::new();
    for id in check_ids()
        .iter()
        .copied()
        .filter(|id| !PAGE_SPECIFIC.contains(id))
    {
        let mut placed: Vec<Placed> = groups(&[])
            .into_iter()
            .map(|group| Placed {
                group,
                positions: Vec::new(),
            })
            .collect();
        for (position, report) in &reports {
            // A report without this check is not compared on it.
            let Some(finding) = report.findings.iter().find(|f| f.id == id) else {
                continue;
            };
            let slot = placed
                .iter_mut()
                .find(|slot| slot.group.statuses.contains(&finding.status))
                .expect("every status has a group");
            slot.group.findings.push(finding);
            slot.positions.push(*position);
        }
        placed.retain(|slot| !slot.positions.is_empty());
        if placed.len() > 1 {
            found.push(Difference {
                title_key: placed[0].group.findings[0].title_key,
                groups: placed,
            });
        }
    }
    // The sort is stable, so checks with the same worst group keep the audit order.
    found.sort_by_key(|difference| priority(difference.groups[0].group.statuses[0]));
    Some(found)
}

/// "To fix: 2, 5", the words of a group and the addresses in it.
pub(crate) fn placed_text(placed: &Placed, language: Language) -> String {
    let positions = placed
        .positions
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let values = BTreeMap::from([
        ("group", language.text(placed.group.label_key()).to_owned()),
        ("positions", positions),
    ]);
    fill(language.text("scan.differenceGroup"), &values)
}

/// The sentence for a scan whose compared checks agree on every checked address.
pub(crate) fn none_text(scan: &ScanRun, language: Language) -> String {
    language.text("scan.differencesNone").replace(
        "{checked}",
        &(scan.entries.len() - scan.failures()).to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::{differences, none_text, placed_text};
    use crate::{
        Finding, InspectionFailure, Report, Status,
        auth::RequestAuthentication,
        check_ids,
        protocol::Http3Probe,
        scan::{SCHEMA_VERSION, ScanEntry, ScanOutcome, ScanRun},
        text::{Language, resource_key},
    };
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Deserialize)]
    struct Case {
        name: String,
        /// Check statuses per address, or null for an address without a report.
        entries: Vec<Option<BTreeMap<String, Status>>>,
        differences: Option<Vec<Expected>>,
    }

    #[derive(Deserialize)]
    struct Expected {
        id: String,
        groups: Vec<(String, Vec<usize>)>,
    }

    fn report(statuses: &BTreeMap<String, Status>) -> Report {
        Report {
            settings: Default::default(),
            http_version: None,
            http3_probe: Http3Probe::NotTested,
            authentication: RequestAuthentication::None,
            origin: "https://shop.test".into(),
            http_status: 200,
            redirects_followed: 0,
            redirect_stopped: false,
            header_count: 0,
            elapsed_ms: 1,
            // In the order of the audit, as a real report lists them.
            findings: check_ids()
                .iter()
                .copied()
                .filter_map(|id| {
                    Some(Finding {
                        id,
                        status: *statuses.get(id)?,
                        title_key: resource_key(&format!("check.{id}"), "check.").unwrap(),
                        detail_key: "detail.https",
                        guidance_key: "guidance.https",
                    })
                })
                .collect(),
        }
    }

    fn scan(case: &Case) -> ScanRun {
        ScanRun {
            schema_version: SCHEMA_VERSION,
            authentication: RequestAuthentication::None,
            entries: case
                .entries
                .iter()
                .enumerate()
                .map(|(index, statuses)| ScanEntry {
                    address: format!("https://shop.test/{index}"),
                    outcome: match statuses {
                        Some(statuses) => ScanOutcome::Report(Box::new(report(statuses))),
                        None => ScanOutcome::Failure(InspectionFailure::from("error.timeout")),
                    },
                })
                .collect(),
        }
    }

    /// The desktop window runs the same cases (apps/desktop/src/audit/differences.test.ts).
    #[test]
    fn differences_match_the_shared_cases() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../tests/fixtures/scan-differences.json"))
                .unwrap();
        assert!(cases.len() >= 8);
        for case in &cases {
            let scan = scan(case);
            let found = differences(&scan).map(|list| {
                list.iter()
                    .map(|difference| {
                        let groups: Vec<_> = difference
                            .groups
                            .iter()
                            .map(|placed| {
                                let key = if placed.group.folded {
                                    "folded".to_owned()
                                } else {
                                    serde_json::to_value(placed.group.statuses[0])
                                        .unwrap()
                                        .as_str()
                                        .unwrap()
                                        .to_owned()
                                };
                                (key, placed.positions.clone())
                            })
                            .collect();
                        (difference.title_key.to_owned(), groups)
                    })
                    .collect::<Vec<_>>()
            });
            let expected = case.differences.as_ref().map(|list| {
                list.iter()
                    .map(|difference| {
                        (
                            format!("check.{}", difference.id),
                            difference.groups.clone(),
                        )
                    })
                    .collect::<Vec<_>>()
            });
            assert_eq!(found, expected, "{}", case.name);
        }
    }

    #[test]
    fn the_texts_name_the_group_the_addresses_and_the_checked_count() {
        let mut statuses = BTreeMap::new();
        statuses.insert("hsts".to_owned(), Status::Warning);
        let warning = report(&statuses);
        statuses.insert("hsts".to_owned(), Status::Pass);
        let pass = report(&statuses);
        let entry = |index: usize, outcome| ScanEntry {
            address: format!("https://shop.test/{index}"),
            outcome,
        };
        let scan = ScanRun {
            schema_version: SCHEMA_VERSION,
            authentication: RequestAuthentication::None,
            entries: vec![
                entry(1, ScanOutcome::Report(Box::new(pass.clone()))),
                entry(2, ScanOutcome::Report(Box::new(warning))),
                entry(3, ScanOutcome::Failure("error.timeout".into())),
                entry(4, ScanOutcome::Report(Box::new(pass))),
            ],
        };
        let found = differences(&scan).unwrap();
        let texts: Vec<_> = found[0]
            .groups
            .iter()
            .map(|placed| placed_text(placed, Language::En))
            .collect();
        assert_eq!(texts, ["To fix: 2", "In order: 1, 4"]);
        assert!(none_text(&scan, Language::En).contains(" 3 "));
    }
}
