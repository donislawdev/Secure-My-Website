//! The glyph and shape of each status, from resources/status-marks.json, which the
//! desktop window reads too.

use crate::Status;
use serde::Deserialize;
use std::sync::OnceLock;

/// How a status is drawn: a text glyph, and an SVG shape on a 16-unit grid. A
/// status that asks for action is a problem or a setting worth a look, so its checks
/// say what to do. A folded status needs nothing from the reader, so its checks wait
/// in one group at the end, closed where the format can close it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusMark {
    pub status: Status,
    #[serde(default, rename = "asksForAction")]
    pub asks_for_action: bool,
    pub text: String,
    pub filled: bool,
    #[serde(default)]
    pub folded: bool,
    pub body: String,
    pub mark: String,
}

/// Every status once, in the order a reader acts on them: problems first.
pub fn status_marks() -> &'static [StatusMark] {
    static MARKS: OnceLock<Vec<StatusMark>> = OnceLock::new();
    MARKS.get_or_init(|| {
        let marks: Vec<StatusMark> =
            serde_json::from_str(include_str!("../../../resources/status-marks.json"))
                .expect("bundled status marks must be valid");
        for status in [
            Status::Pass,
            Status::Warning,
            Status::Review,
            Status::Info,
            Status::NotApplicable,
        ] {
            assert_eq!(
                marks.iter().filter(|mark| mark.status == status).count(),
                1,
                "bundled status marks must list every status once"
            );
        }
        assert!(
            marks.is_sorted_by_key(|mark| mark.folded),
            "bundled status marks must list the folded statuses last"
        );
        assert!(
            !marks.iter().any(|mark| mark.folded && mark.asks_for_action),
            "a folded status must not ask for action"
        );
        marks
    })
}

pub fn status_mark(status: Status) -> &'static StatusMark {
    status_marks()
        .iter()
        .find(|mark| mark.status == status)
        .expect("every status has a mark")
}
