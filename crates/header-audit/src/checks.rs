//! What is settled about each check and each of its results before any site is
//! asked: the order of the checks, the note under what a check saw, and for every
//! result how serious it is and which advice goes with it.
//!
//! It all comes from resources/checks.json, which the desktop window reads too, so
//! a new check or result is described once and no surface can miss it. A result
//! stands under the check that gives it, or under `shared` when several checks do.
//! The table also names the state of the setting, which only the window shows. Some states
//! say that the site was not judged, and such a result is no bug to report. For the others
//! the table says how somebody without the program can see what a check found.
//!
//! A weight is the number of points the Mozilla HTTP Observatory deducts for that
//! problem, or an estimate where it has no test.

use crate::text::resource_key;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Table {
    /// A warning at least this heavy makes the result say protections are missing.
    serious: u16,
    /// At most this many warnings are suggested to start with.
    start_with: usize,
    /// The states of results that do not judge the site.
    not_judged: Vec<String>,
    checks: Vec<Check>,
    shared: BTreeMap<String, CheckResult>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    id: String,
    see: See,
    note: Option<Note>,
    results: BTreeMap<String, CheckResult>,
}

/// How somebody without the program can see what a check found, for a bug report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum See {
    /// In the headers of the page.
    Headers,
    /// In the headers of the page or in a meta tag of its HTML.
    HeadersAndHtml,
    /// In the headers of an answer to another site.
    Cors,
    /// By opening the http:// address.
    Redirect,
    SecurityTxt,
    Dns,
    /// On hstspreload.org.
    PreloadList,
    /// By opening the files.
    ExposedFiles,
    /// In the messages of a browser about the page.
    Console,
    /// In the HTML of the page.
    Source,
    /// Only by another scan, because no one tool shows every result of the check.
    Scan,
}

/// What the evidence of a check covers and what it leaves out.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    text: String,
    when: NoteWhen,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum NoteWhen {
    Always,
    /// Only when the check has evidence to show.
    Evidence,
}

#[derive(Deserialize)]
struct CheckResult {
    weight: u16,
    state: String,
    guidance: String,
}

/// A result with the check that gives it, `None` when several do.
struct Known {
    check: Option<&'static str>,
    weight: u16,
    guidance: &'static str,
    judged: bool,
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        serde_json::from_str(include_str!("../../../resources/checks.json"))
            .expect("bundled checks must be valid")
    })
}

fn results() -> &'static HashMap<&'static str, Known> {
    static RESULTS: OnceLock<HashMap<&str, Known>> = OnceLock::new();
    RESULTS.get_or_init(|| {
        let table = table();
        let of_checks = table
            .checks
            .iter()
            .flat_map(|check| check.results.iter().map(|item| (Some(&*check.id), item)));
        let shared = table.shared.iter().map(|item| (None, item));
        let mut results = HashMap::new();
        for (check, (detail_key, result)) in of_checks.chain(shared) {
            let known = Known {
                check,
                weight: result.weight,
                guidance: resource_key(&result.guidance, "guidance.")
                    .expect("bundled checks must name advice that exists"),
                judged: check.is_some() && !table.not_judged.contains(&result.state),
            };
            assert!(
                results.insert(detail_key.as_str(), known).is_none(),
                "bundled checks must list each result once"
            );
        }
        results
    })
}

/// Every check of an audit, in the order the audit reports them.
pub fn check_ids() -> &'static [&'static str] {
    static IDS: OnceLock<Vec<&str>> = OnceLock::new();
    IDS.get_or_init(|| table().checks.iter().map(|check| &*check.id).collect())
}

/// The name of a check.
pub(crate) fn title_key(id: &str) -> &'static str {
    resource_key(&format!("check.{id}"), "check.").expect("every check has a name")
}

/// What to do about a result of a check.
pub(crate) fn guidance_key(id: &str, detail_key: &str) -> &'static str {
    let result = results()
        .get(detail_key)
        .expect("every result is described in resources/checks.json");
    debug_assert!(
        result.check.is_none_or(|check| check == id),
        "{detail_key} is not a result of {id} in resources/checks.json"
    );
    result.guidance
}

/// How serious a result is. Within a status, heavier results come first.
pub fn weight(detail_key: &str) -> u16 {
    results().get(detail_key).map_or(0, |result| result.weight)
}

/// Whether a result says something about the site. The others say that the check could
/// not judge it, and so do the results that several checks share.
pub(crate) fn is_judged(detail_key: &str) -> bool {
    results()
        .get(detail_key)
        .is_some_and(|result| result.judged)
}

/// How somebody without the program can see what a check found.
pub(crate) fn see(id: &str) -> See {
    let check = table().checks.iter().find(|check| check.id == id);
    check.map_or(See::Scan, |check| check.see)
}

/// Whether a warning of this kind makes the result say protections are missing.
pub(crate) fn is_serious(detail_key: &str) -> bool {
    weight(detail_key) >= table().serious
}

/// At most this many warnings are suggested to start with.
pub(crate) fn start_with() -> usize {
    table().start_with
}

/// The note under what a check saw. `evidence` tells whether it saw anything.
pub(crate) fn note(id: &str, evidence: bool) -> Option<&'static str> {
    table()
        .checks
        .iter()
        .find(|check| check.id == id)
        .and_then(|check| check.note.as_ref())
        .filter(|note| evidence || note.when == NoteWhen::Always)
        .map(|note| note.text.as_str())
}

/// Every result only this check gives.
#[cfg(test)]
pub(crate) fn details_of(id: &str) -> Vec<&'static str> {
    let check = table().checks.iter().find(|check| check.id == id);
    check.map_or_else(Vec::new, |check| {
        check.results.keys().map(String::as_str).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn english_keys(prefix: &str) -> Vec<String> {
        let en: BTreeMap<String, String> =
            serde_json::from_str(include_str!("../../../resources/en.json")).unwrap();
        en.into_keys()
            .filter(|key| key.starts_with(prefix))
            .collect()
    }

    #[test]
    fn every_result_with_a_text_is_described_once_and_nothing_else_is() {
        let mut texts = english_keys("detail.");
        texts.sort();
        let mut described: Vec<_> = results().keys().copied().collect();
        described.sort();
        assert_eq!(described, texts.iter().collect::<Vec<_>>());
        assert!(start_with() > 0);
    }

    #[test]
    fn every_check_has_a_name_results_and_a_note_that_exists() {
        let mut named: Vec<_> = english_keys("check.");
        let mut ids: Vec<_> = check_ids()
            .iter()
            .map(|id| title_key(id).to_owned())
            .collect();
        named.sort();
        ids.sort();
        assert_eq!(ids, named);
        for check in &table().checks {
            assert!(!check.results.is_empty(), "{}", check.id);
            if let Some(note) = &check.note {
                assert!(resource_key(&note.text, "").is_some(), "{}", note.text);
            }
        }
    }

    #[test]
    fn a_result_that_does_not_judge_the_site_is_told_apart() {
        for judged in [
            "detail.hstsMissing",
            "detail.cspInline",
            "detail.caaMissing",
        ] {
            assert!(is_judged(judged), "{judged}");
        }
        for other in [
            "detail.caaNoAnswer",
            "detail.hstsUncertain",
            "detail.pagePartial",
            "detail.redirectStopped",
            "detail.planted",
        ] {
            assert!(!is_judged(other), "{other}");
        }
        // A state nothing has would be a typing mistake that lets every result through.
        let states: Vec<_> = table()
            .checks
            .iter()
            .flat_map(|check| check.results.values())
            .map(|result| &result.state)
            .collect();
        for state in &table().not_judged {
            assert!(states.contains(&state), "{state}");
        }
    }

    #[test]
    fn a_note_waits_for_evidence_only_where_the_table_says_so() {
        assert_eq!(note("mixed", true), Some("mixed.scope"));
        assert_eq!(note("mixed", false), None);
        assert_eq!(note("cookies", false), Some("cookie.scope"));
        assert_eq!(note("hsts", true), None);
        assert_eq!(note("unknown", true), None);
    }

    #[test]
    #[should_panic(expected = "is not a result of cors")]
    fn a_result_given_by_the_wrong_check_fails_the_tests() {
        guidance_key("cors", "detail.hsts");
    }
}
