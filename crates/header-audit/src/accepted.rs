//! Warnings a team has accepted in a scan project. Each names one warning, a check
//! and its explanation, the page it applies to or every page of the project, a reason
//! and an optional last day. An accepted warning stays a warning in every report. The
//! project only says that it does not fail a check, and only until its last day ends.

use crate::{
    CHECK_IDS, Finding, Status, comparison::ScanComparison, project::ProjectError, scan::ScanRun,
    text::resource_key,
};
use serde::{Deserialize, Serialize, Serializer};
use time::{Date, Month, OffsetDateTime};

/// More would be a project that hides most of what its scans find.
pub const MAX_ACCEPTED_WARNINGS: usize = 100;
/// A reason is a sentence or two, shown on one line in a terminal.
pub const MAX_REASON_CHARS: usize = 500;
/// The settings of an accepted warning, in the order they are written.
pub(crate) const FIELDS: [&str; 5] = ["check", "detail", "address", "reason", "lastDay"];

/// One accepted warning, checked against the pages of its project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedWarning {
    check: &'static str,
    detail: &'static str,
    /// The page as a report names it. None applies to every page of the project.
    address: Option<String>,
    reason: String,
    last_day: Option<Date>,
}

impl AcceptedWarning {
    pub const fn check(&self) -> &'static str {
        self.check
    }

    pub const fn detail(&self) -> &'static str {
        self.detail
    }

    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The last day, written `YYYY-MM-DD`.
    pub fn last_day(&self) -> Option<String> {
        self.last_day.map(date_text)
    }

    fn applies_to(&self, page: &str) -> bool {
        self.address
            .as_deref()
            .is_none_or(|address| address == page)
    }

    fn covers(&self, page: &str, finding: &Finding) -> bool {
        finding.status == Status::Warning
            && finding.id == self.check
            && finding.detail_key == self.detail
            && self.applies_to(page)
    }

    /// Two accepted warnings for one warning on one page would leave it unclear which
    /// reason and last day apply.
    fn overlaps(&self, other: &Self) -> bool {
        self.check == other.check
            && self.detail == other.detail
            && (self.address.is_none() || other.address.is_none() || self.address == other.address)
    }
}

impl Serialize for AcceptedWarning {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct FileAcceptedWarning<'a> {
            check: &'a str,
            detail: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            address: Option<&'a str>,
            reason: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            last_day: Option<String>,
        }
        FileAcceptedWarning {
            check: self.check,
            detail: self.detail,
            address: self.address(),
            reason: &self.reason,
            last_day: self.last_day(),
        }
        .serialize(serializer)
    }
}

/// An accepted warning as typed or read, before it is checked.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptedWarningInput {
    pub check: String,
    pub detail: String,
    #[serde(default)]
    pub address: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub last_day: Option<String>,
}

impl AcceptedWarningInput {
    /// `pages` are the addresses of the project as a report names them.
    fn check(&self, pages: &[String]) -> Result<AcceptedWarning, ProjectError> {
        let wrong = |name| ProjectError::setting("error.projectValue", name);
        let check = CHECK_IDS
            .into_iter()
            .find(|id| *id == self.check)
            .ok_or_else(|| wrong("check"))?;
        let detail = resource_key(&self.detail, "detail.").ok_or_else(|| wrong("detail"))?;
        let address = self
            .address
            .as_deref()
            .map(|address| page(address, pages))
            .transpose()?;
        let reason = self.reason.trim();
        if !valid_reason(reason) {
            return Err(wrong("reason"));
        }
        let last_day = self
            .last_day
            .as_deref()
            .map(|text| parse_date(text).ok_or_else(|| wrong("lastDay")))
            .transpose()?;
        Ok(AcceptedWarning {
            check,
            detail,
            address,
            reason: reason.to_owned(),
            last_day,
        })
    }
}

/// The page of a project an accepted warning names, in the form a report names it.
/// An address with a query never matches, because a report names pages without one.
fn page(address: &str, pages: &[String]) -> Result<String, ProjectError> {
    crate::parse_target(address)
        .ok()
        .and_then(|url| pages.iter().find(|page| **page == url.as_str()).cloned())
        .ok_or_else(|| "error.acceptedAddress".into())
}

/// A reason is shown in terminals and windows, so it is one line of plain text.
pub fn valid_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.chars().count() <= MAX_REASON_CHARS
        && !reason
            .chars()
            .any(|ch| ch.is_control() || is_direction_control(ch))
}

/// Characters that reorder the text around them. In a reason they could make a
/// terminal show something other than what the file says.
const fn is_direction_control(ch: char) -> bool {
    matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// A calendar day written `YYYY-MM-DD`, the only form a project accepts.
pub fn parse_date(text: &str) -> Option<Date> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<u16> {
        let digits = &bytes[range];
        digits.iter().all(u8::is_ascii_digit).then(|| {
            digits
                .iter()
                .fold(0_u16, |n, digit| n * 10 + u16::from(*digit - b'0'))
        })
    };
    let month = Month::try_from(u8::try_from(number(5..7)?).ok()?).ok()?;
    let day = u8::try_from(number(8..10)?).ok()?;
    Date::from_calendar_date(i32::from(number(0..4)?), month, day).ok()
}

fn date_text(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

/// Today in UTC. An accepted warning applies through its last day in UTC, so a CI
/// runner and a desktop app give the same answer on the same day.
pub fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

/// The accepted warnings of a project. No two of them cover the same warning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AcceptedWarnings(Vec<AcceptedWarning>);

impl AcceptedWarnings {
    /// `pages` are the addresses of the project as a report names them.
    pub fn new(inputs: &[AcceptedWarningInput], pages: &[String]) -> Result<Self, ProjectError> {
        if inputs.len() > MAX_ACCEPTED_WARNINGS {
            return Err(ProjectError::setting(
                "error.projectValue",
                "acceptedWarnings",
            ));
        }
        let mut list: Vec<AcceptedWarning> = Vec::with_capacity(inputs.len());
        for (index, input) in inputs.iter().enumerate() {
            let accepted = input
                .check(pages)
                .map_err(|error| error.in_accepted(index))?;
            if let Some(first) = list.iter().position(|seen| seen.overlaps(&accepted)) {
                return Err(ProjectError {
                    first: Some(first),
                    ..ProjectError::from("error.acceptedOverlap")
                }
                .in_accepted(index));
            }
            list.push(accepted);
        }
        Ok(Self(list))
    }

    pub fn as_slice(&self) -> &[AcceptedWarning] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The accepted warnings as they stand on `today`.
    pub const fn on(&self, today: Date) -> Judge<'_> {
        Judge {
            accepted: self,
            today,
        }
    }
}

/// Whether an accepted warning still applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    /// The last day has passed, so the warning counts again.
    Ended,
}

/// The accepted warning that covers one warning, and whether it still applies.
#[derive(Clone, Copy, Debug)]
pub struct Judgement<'a> {
    /// Zero-based, in project order.
    pub index: usize,
    pub accepted: &'a AcceptedWarning,
    pub verdict: Verdict,
}

/// What the accepted warnings of a project did in one scan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Review {
    /// Warnings across all reports of the scan.
    pub warnings: usize,
    /// Warnings with an accepted warning that still applies. They fail no check.
    pub accepted: usize,
    /// Accepted warnings that covered a warning after their last day, in project order.
    pub ended: Vec<usize>,
    /// Accepted warnings that covered no warning on a page with a report, in project
    /// order. A page without a report says nothing about them.
    pub unused: Vec<usize>,
}

impl Review {
    /// Warnings that fail a check.
    pub const fn open(&self) -> usize {
        self.warnings - self.accepted
    }
}

/// The accepted warnings of a project on one day.
#[derive(Clone, Copy, Debug)]
pub struct Judge<'a> {
    accepted: &'a AcceptedWarnings,
    today: Date,
}

impl<'a> Judge<'a> {
    pub const fn accepted(&self) -> &'a AcceptedWarnings {
        self.accepted
    }

    /// The accepted warning that covers a finding on a page, if the finding is a warning.
    pub fn judge(&self, page: &str, finding: &Finding) -> Option<Judgement<'a>> {
        let accepted = self.accepted.as_slice();
        let (index, accepted) = accepted
            .iter()
            .enumerate()
            .find(|(_, accepted)| accepted.covers(page, finding))?;
        let verdict = if accepted.last_day.is_some_and(|last| self.today > last) {
            Verdict::Ended
        } else {
            Verdict::Accepted
        };
        Some(Judgement {
            index,
            accepted,
            verdict,
        })
    }

    /// How many accepted warnings are past their last day.
    pub fn ended(&self) -> usize {
        self.accepted
            .as_slice()
            .iter()
            .filter(|accepted| accepted.last_day.is_some_and(|last| self.today > last))
            .count()
    }

    fn applies(&self, page: &str, finding: &Finding) -> bool {
        self.judge(page, finding)
            .is_some_and(|judgement| judgement.verdict == Verdict::Accepted)
    }

    pub fn review(&self, scan: &ScanRun) -> Review {
        let count = self.accepted.as_slice().len();
        let (mut matched, mut checked, mut ended) =
            (vec![false; count], vec![false; count], vec![false; count]);
        let mut review = Review::default();
        for entry in &scan.entries {
            let Some(report) = entry.report() else {
                continue;
            };
            for (index, accepted) in self.accepted.as_slice().iter().enumerate() {
                checked[index] |= accepted.applies_to(&entry.address);
            }
            for finding in &report.findings {
                if finding.status != Status::Warning {
                    continue;
                }
                review.warnings += 1;
                if let Some(judgement) = self.judge(&entry.address, finding) {
                    matched[judgement.index] = true;
                    match judgement.verdict {
                        Verdict::Accepted => review.accepted += 1,
                        Verdict::Ended => ended[judgement.index] = true,
                    }
                }
            }
        }
        review.ended = (0..count).filter(|&index| ended[index]).collect();
        review.unused = (0..count)
            .filter(|&index| checked[index] && !matched[index])
            .collect();
        review
    }

    /// New warnings of a comparison that no accepted warning covers today. A baseline
    /// gate fails on these. The second scan is the one that has just run.
    pub fn open_new_warnings(&self, comparison: &ScanComparison) -> usize {
        comparison
            .entries
            .iter()
            .filter_map(|entry| Some((entry.second.as_ref()?.address.as_str(), entry)))
            .map(|(page, entry)| {
                let changed = entry.reports.iter().flat_map(|reports| {
                    reports
                        .changes
                        .iter()
                        .filter(|change| change.new_warning)
                        .map(|change| &change.second)
                });
                changed
                    .chain(&entry.unmatched_warnings)
                    .filter(|finding| !self.applies(page, finding))
                    .count()
            })
            .sum()
    }
}

#[cfg(test)]
mod tests;
