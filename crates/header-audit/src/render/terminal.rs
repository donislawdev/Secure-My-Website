//! The report as text in a terminal, always in English like the rest of the CLI.
//!
//! A report opens with its answer and the problems to fix first, then lists its
//! checks in groups, problems first, and ends with the technical details. Facts
//! line up in a column, and every status is a glyph and a word. Colour is an extra the caller turns on only for a terminal
//! that understands it. Without it nothing is lost, and nothing in a pipe or a
//! file carries escape codes.

use super::{
    Fact, Group, Tone, asks_for_action,
    differences::{differences, none_text, placed_text},
    entry_heading, evidence, evidence_note, failure_lines, final_origin_fact, groups, notices,
    present_groups, response_facts, scan_summary, status_mark, summary,
};
use crate::{
    Finding, InspectionFailure, Report, Status,
    accepted::{AcceptedWarning, Judge, Judgement, Verdict},
    comparison::{EntryComparison, EntrySide, ReportComparison, ResponseContext, ScanComparison},
    scan::{ScanOutcome, ScanRun},
    text::Language,
};
use std::io::{self, Write};

const LANGUAGE: Language = Language::En;
const INDENT: &str = "    ";

/// Escape codes for one kind of text, or nothing when colour is off.
#[derive(Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    pub const fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(self, out: &mut impl Write, code: &str, text: &str) -> io::Result<()> {
        if self.color {
            write!(out, "\x1b[{code}m")?;
        }
        for ch in super::visible(text) {
            write!(out, "{ch}")?;
        }
        if self.color {
            write!(out, "\x1b[0m")?;
        }
        Ok(())
    }

    fn status_code(status: Status) -> &'static str {
        match status {
            Status::Pass => "32",
            Status::Warning => "33",
            Status::Review => "94",
            Status::Info => "39",
            Status::NotApplicable => "90",
        }
    }

    fn status(self, out: &mut impl Write, status: Status, text: &str) -> io::Result<()> {
        self.paint(out, Self::status_code(status), text)
    }

    fn strong(self, out: &mut impl Write, text: &str) -> io::Result<()> {
        self.paint(out, "1", text)
    }

    fn muted(self, out: &mut impl Write, text: &str) -> io::Result<()> {
        self.paint(out, "90", text)
    }
}

fn width(text: &str) -> usize {
    text.chars().count()
}

fn plain(out: &mut impl Write, text: &str) -> io::Result<()> {
    for ch in super::visible(text) {
        write!(out, "{ch}")?;
    }
    Ok(())
}

/// A value that may span lines: the first line where the cursor is, the rest
/// under it at the same column.
fn lines(out: &mut impl Write, value: &str, column: usize) -> io::Result<()> {
    for (index, line) in value.lines().enumerate() {
        if index > 0 {
            write!(out, "\n{}", " ".repeat(column))?;
        }
        plain(out, line)?;
    }
    writeln!(out)
}

fn status_label(status: Status) -> String {
    format!(
        "{} {}",
        status_mark(status).text,
        LANGUAGE.text(status.key())
    )
}

/// The whole scan, or only the checks with one status when `filter` is set. Several
/// addresses get a heading each and a closing summary that names any address without
/// a report. With the accepted warnings of a project, each warning says whether one
/// covers it, and a last summary says what they did.
pub fn write_scan(
    out: &mut impl Write,
    scan: &ScanRun,
    imported: bool,
    filter: Option<Status>,
    accepted: Option<Judge<'_>>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    if imported {
        style.muted(out, t("import.notice"))?;
        write!(out, "\n\n")?;
    }
    let total = scan.entries.len();
    for (index, entry) in scan.entries.iter().enumerate() {
        if total > 1 {
            if index > 0 {
                writeln!(out)?;
            }
            style.muted(out, &entry_heading(index + 1, total, LANGUAGE))?;
            writeln!(out)?;
        }
        style.strong(out, &entry.address)?;
        writeln!(out)?;
        match &entry.outcome {
            ScanOutcome::Report(report) => {
                let page = Page {
                    address: &entry.address,
                    final_origin: entry.final_origin(),
                };
                write_report(out, report, page, filter, accepted, style)?;
            }
            ScanOutcome::Failure(failure) => write_failure(out, failure, style)?,
        }
    }
    if total > 1 {
        write_scan_summary(out, scan, style)?;
    }
    if let Some(judge) = accepted.filter(|judge| !judge.accepted().is_empty()) {
        write_accepted_summary(out, scan, judge, style)?;
    }
    Ok(())
}

/// The page a report is about, as the scan names it.
#[derive(Clone, Copy)]
struct Page<'a> {
    address: &'a str,
    final_origin: Option<&'a str>,
}

/// What the accepted warnings of a project did in a scan: how many warnings they
/// cover, which have passed their last day and which match nothing. Printed after
/// the report, or alone on stderr when the report goes to a file.
pub fn write_accepted_summary(
    out: &mut impl Write,
    scan: &ScanRun,
    judge: Judge<'_>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    let review = judge.review(scan);
    writeln!(out)?;
    style.strong(out, t("accepted.title"))?;
    write!(out, "  ")?;
    style.muted(
        out,
        &t("accepted.summary")
            .replace("{accepted}", &review.accepted.to_string())
            .replace("{warnings}", &review.warnings.to_string()),
    )?;
    writeln!(out)?;
    let list = judge.accepted().as_slice();
    let notes = review
        .ended
        .iter()
        .map(|&index| (index, Status::Warning, "accepted.summaryEnded"))
        .chain(
            review
                .unused
                .iter()
                .map(|&index| (index, Status::Info, "accepted.summaryUnused")),
        );
    for (index, status, key) in notes {
        write!(out, "  ")?;
        style.status(out, status, &status_mark(status).text)?;
        write!(out, " ")?;
        lines(out, &accepted_note(key, index, &list[index]), 4)?;
    }
    Ok(())
}

/// A sentence about one accepted warning, which names it by its place, check and page.
fn accepted_note(key: &str, index: usize, accepted: &AcceptedWarning) -> String {
    let t = |key| LANGUAGE.text(key);
    LANGUAGE
        .text(key)
        .replace("{position}", &(index + 1).to_string())
        .replace("{check}", t(&format!("check.{}", accepted.check())))
        .replace(
            "{lastDay}",
            accepted.last_day().as_deref().unwrap_or_default(),
        )
        .replace(
            "{address}",
            accepted.address().unwrap_or(t("accepted.everyAddress")),
        )
}

/// After a warning's title: that the project accepts it, or that the acceptance ended.
fn write_accepted_tag(out: &mut impl Write, judgement: Judgement, style: Style) -> io::Result<()> {
    style.muted(out, "  |  ")?;
    match judgement.verdict {
        Verdict::Accepted => style.muted(out, LANGUAGE.text("accepted.tag")),
        Verdict::Ended => style.status(out, Status::Warning, LANGUAGE.text("accepted.endedTag")),
    }
}

/// Under a warning: why the project accepts it and until when.
fn write_accepted_line(out: &mut impl Write, judgement: Judgement, style: Style) -> io::Result<()> {
    let accepted = judgement.accepted;
    let key = match (judgement.verdict, accepted.last_day()) {
        (Verdict::Ended, _) => "accepted.ended",
        (Verdict::Accepted, Some(_)) => "accepted.through",
        (Verdict::Accepted, None) => "accepted.always",
    };
    let label = accepted_note(key, judgement.index, accepted);
    write!(out, "{INDENT}")?;
    match judgement.verdict {
        Verdict::Accepted => style.strong(out, &label)?,
        Verdict::Ended => style.status(out, Status::Warning, &label)?,
    }
    write!(out, " ")?;
    lines(out, accepted.reason(), INDENT.len())
}

fn judged<'a>(
    accepted: Option<Judge<'a>>,
    page: Option<&str>,
    finding: &Finding,
) -> Option<Judgement<'a>> {
    accepted?.judge(page?, finding)
}

fn write_failure(
    out: &mut impl Write,
    failure: &InspectionFailure,
    style: Style,
) -> io::Result<()> {
    style.status(
        out,
        Status::Warning,
        &format!(
            "{} {}",
            status_mark(Status::Warning).text,
            LANGUAGE.text("scan.notChecked")
        ),
    )?;
    writeln!(out)?;
    for line in failure_lines(failure, LANGUAGE) {
        write!(out, "{INDENT}")?;
        lines(out, &line, INDENT.len())?;
    }
    Ok(())
}

/// Every address once more, with its checks counted in groups or that it has no report.
fn write_scan_summary(out: &mut impl Write, scan: &ScanRun, style: Style) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    writeln!(out)?;
    style.strong(out, t("scan.title"))?;
    write!(out, "  ")?;
    style.muted(out, &scan_summary(scan, LANGUAGE))?;
    writeln!(out)?;
    let number = scan.entries.len().to_string().len();
    for (index, entry) in scan.entries.iter().enumerate() {
        write!(out, "  {:>number$}  ", index + 1)?;
        plain(out, &entry.address)?;
        write!(out, "\n  {}  ", " ".repeat(number))?;
        match entry.report() {
            Some(report) => write_group_counts(out, &present_groups(report), style)?,
            None => style.status(
                out,
                Status::Warning,
                &format!(
                    "{} {}",
                    status_mark(Status::Warning).text,
                    t("scan.notChecked")
                ),
            )?,
        }
        writeln!(out)?;
    }
    if scan.failures() > 0 {
        writeln!(out)?;
        style.status(out, Status::Warning, &status_mark(Status::Warning).text)?;
        write!(out, " ")?;
        style.strong(out, &format!("{}.", t("scan.incompleteTitle")))?;
        write!(out, " ")?;
        lines(out, t("scan.incomplete"), 2)?;
    }
    write_differences(out, scan, style)
}

/// The checks whose result is not the same on every checked address, each with its
/// groups on the next line, or that there are none. Nothing when fewer than two
/// addresses have a report.
fn write_differences(out: &mut impl Write, scan: &ScanRun, style: Style) -> io::Result<()> {
    let Some(found) = differences(scan) else {
        return Ok(());
    };
    let t = |key| LANGUAGE.text(key);
    writeln!(out)?;
    style.strong(out, t("scan.differencesTitle"))?;
    write!(out, "\n  ")?;
    if found.is_empty() {
        style.muted(out, &none_text(scan, LANGUAGE))?;
        return writeln!(out);
    }
    style.muted(out, t("scan.differencesLead"))?;
    writeln!(out)?;
    for difference in &found {
        write!(out, "  ")?;
        plain(out, t(difference.title_key))?;
        write!(out, "\n    ")?;
        for (index, placed) in difference.groups.iter().enumerate() {
            if index > 0 {
                style.muted(out, " · ")?;
            }
            let text = placed_text(placed, LANGUAGE);
            if placed.group.folded {
                style.muted(out, &text)?;
            } else {
                let status = placed.group.statuses[0];
                style.status(out, status, &format!("{} {text}", status_mark(status).text))?;
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

/// A group's heading: the glyph of its status and its words, with the number of
/// checks shown. The folded group has no single glyph, so it has none.
fn group_title(group: &Group, shown: usize) -> String {
    let label = LANGUAGE.text(group.label_key());
    if group.folded {
        format!("{label} ({shown})")
    } else {
        format!("{} {label} ({shown})", status_mark(group.statuses[0]).text)
    }
}

/// "▲ 2 To fix · ◆ 1 Worth a look · ✓ 6 In order · 4 Nothing to do".
fn write_group_counts(out: &mut impl Write, groups: &[Group], style: Style) -> io::Result<()> {
    for (index, group) in groups.iter().enumerate() {
        if index > 0 {
            style.muted(out, " · ")?;
        }
        let label = LANGUAGE.text(group.label_key());
        let count = group.findings.len();
        if group.folded {
            style.muted(out, &format!("{count} {label}"))?;
        } else {
            let status = group.statuses[0];
            style.status(
                out,
                status,
                &format!("{} {count} {label}", status_mark(status).text),
            )?;
        }
    }
    Ok(())
}

/// One report: the answer, the notices that limit what it means, its checks in
/// groups, then the technical details.
fn write_report(
    out: &mut impl Write,
    report: &Report,
    page: Page,
    filter: Option<Status>,
    accepted: Option<Judge<'_>>,
    style: Style,
) -> io::Result<()> {
    write_answer(out, report, page, accepted, style)?;
    write_notices(out, report, page, style)?;

    let groups = groups(&report.findings);
    writeln!(out)?;
    style.strong(out, LANGUAGE.text("checks.title"))?;
    write!(out, "  ")?;
    write_group_counts(out, &groups, style)?;
    writeln!(out)?;
    if let Some(status) = filter {
        write_filter_note(out, report, status, style)?;
    }
    let shown = |finding: &&Finding| filter.is_none_or(|status| finding.status == status);
    for group in &groups {
        let findings: Vec<_> = group.findings.iter().copied().filter(shown).collect();
        if findings.is_empty() {
            continue;
        }
        writeln!(out)?;
        let title = group_title(group, findings.len());
        if group.folded {
            style.strong(out, &title)?;
        } else {
            style.status(out, group.statuses[0], &title)?;
        }
        writeln!(out)?;
        for (index, finding) in findings.into_iter().enumerate() {
            if index > 0 && asks_for_action(finding.status) {
                writeln!(out)?;
            }
            let judgement = judged(accepted, Some(page.address), finding);
            write_finding(out, finding, group.mixed(), judgement, style)?;
        }
    }

    writeln!(out)?;
    style.strong(out, LANGUAGE.text("finding.technical"))?;
    writeln!(out)?;
    write!(out, "  ")?;
    style.strong(out, LANGUAGE.text("result.responseDetails"))?;
    writeln!(out)?;
    write!(out, "{INDENT}")?;
    style.muted(out, LANGUAGE.text("report.lead"))?;
    writeln!(out)?;
    write_facts(out, &response_facts(report, LANGUAGE), INDENT, style)?;
    for group in &groups {
        for finding in group.findings.iter().copied().filter(shown) {
            write_evidence(out, report, finding, style)?;
        }
    }
    Ok(())
}

/// The result in one sentence and the findings to start with.
fn write_answer(
    out: &mut impl Write,
    report: &Report,
    page: Page,
    accepted: Option<Judge<'_>>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    let summary = summary::summary_with(report, |finding| {
        accepted.is_some_and(|judge| judge.applies(page.address, finding))
    });
    style.status(out, summary.tone, &status_mark(summary.tone).text)?;
    write!(out, " ")?;
    style.strong(out, t(summary.sentence_key))?;
    writeln!(out)?;
    if !summary.start_with.is_empty() {
        writeln!(out)?;
        style.strong(out, t("summary.startWith"))?;
        writeln!(out)?;
        for (index, finding) in summary.start_with.iter().enumerate() {
            let number = format!("  {}. ", index + 1);
            write!(out, "{number}")?;
            style.strong(out, t(finding.title_key))?;
            write!(out, "\n{}", " ".repeat(width(&number)))?;
            lines(out, t(finding.guidance_key), width(&number))?;
        }
    }
    // Says why an accepted warning is not among the ones to start with.
    if summary.accepted > 0 {
        writeln!(out)?;
        style.muted(
            out,
            &t("accepted.pageSummary")
                .replace("{accepted}", &summary.accepted.to_string())
                .replace("{warnings}", &summary.warnings.to_string()),
        )?;
        writeln!(out)?;
    }
    Ok(())
}

/// What limits the meaning of the result, and the origin the page moved to.
fn write_notices(
    out: &mut impl Write,
    report: &Report,
    page: Page,
    style: Style,
) -> io::Result<()> {
    for notice in notices(report, LANGUAGE) {
        writeln!(out)?;
        if notice.tone == Tone::Caution {
            style.status(out, Status::Warning, &status_mark(Status::Warning).text)?;
            write!(out, " ")?;
        }
        if let Some(title) = notice.title {
            style.strong(out, &format!("{title}."))?;
            write!(out, " ")?;
        }
        plain(out, &notice.text)?;
        writeln!(out)?;
    }
    if let Some(origin) = final_origin_fact(page.final_origin, LANGUAGE) {
        writeln!(out)?;
        write_facts(out, &[origin], "", style)?;
    }
    Ok(())
}

/// How many checks the status filter shows, so hidden warnings are never silent.
fn write_filter_note(
    out: &mut impl Write,
    report: &Report,
    status: Status,
    style: Style,
) -> io::Result<()> {
    let count = |status| {
        let findings = report.findings.iter();
        findings.filter(|f| f.status == status).count().to_string()
    };
    style.muted(
        out,
        &LANGUAGE
            .text("filter.summary")
            .replace("{status}", LANGUAGE.text(status.key()))
            .replace("{shown}", &count(status))
            .replace("{total}", &report.findings.len().to_string())
            .replace("{warnings}", &count(Status::Warning)),
    )?;
    writeln!(out)
}

/// One check: its name, what was found and, when there is something to do, what.
fn write_finding(
    out: &mut impl Write,
    finding: &Finding,
    name_status: bool,
    judgement: Option<Judgement<'_>>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    write!(out, "  ")?;
    style.strong(out, t(finding.title_key))?;
    if name_status {
        write!(out, "  ")?;
        let label = format!("({})", status_label(finding.status));
        style.status(out, finding.status, &label)?;
    }
    if let Some(judgement) = judgement {
        write_accepted_tag(out, judgement, style)?;
    }
    writeln!(out)?;
    write!(out, "{INDENT}")?;
    lines(out, t(finding.detail_key), INDENT.len())?;
    if asks_for_action(finding.status) {
        write!(out, "{INDENT}")?;
        style.strong(out, &format!("{}:", t("finding.nextStep")))?;
        write!(out, " ")?;
        lines(out, t(finding.guidance_key), INDENT.len())?;
    }
    if let Some(judgement) = judgement {
        write_accepted_line(out, judgement, style)?;
    }
    Ok(())
}

/// The technical details of one check. Nothing when it recorded none.
fn write_evidence(
    out: &mut impl Write,
    report: &Report,
    finding: &Finding,
    style: Style,
) -> io::Result<()> {
    let rows = evidence(report, finding, LANGUAGE);
    let note = evidence_note(finding, &rows);
    if rows.is_empty() && note.is_none() {
        return Ok(());
    }
    write!(out, "  ")?;
    style.strong(out, LANGUAGE.text(finding.title_key))?;
    writeln!(out)?;
    if let Some(note) = note {
        write!(out, "{INDENT}")?;
        style.muted(out, LANGUAGE.text(note))?;
        writeln!(out)?;
    }
    for (label, value) in &rows {
        write!(out, "{INDENT}")?;
        style.muted(out, &format!("{label}:"))?;
        write!(out, " ")?;
        lines(out, value, INDENT.len() * 2)?;
    }
    Ok(())
}

/// Facts in two columns, the labels muted and lined up.
fn write_facts(out: &mut impl Write, facts: &[Fact], indent: &str, style: Style) -> io::Result<()> {
    let column = facts
        .iter()
        .map(|fact| width(fact.label))
        .max()
        .unwrap_or(0)
        + 2;
    for fact in facts {
        write!(out, "{indent}")?;
        style.muted(out, fact.label)?;
        write!(out, "{}", " ".repeat(column - width(fact.label)))?;
        plain(out, &fact.value)?;
        writeln!(out)?;
    }
    Ok(())
}

fn context_facts(context: &ResponseContext) -> Vec<(&'static str, String)> {
    let t = |key| LANGUAGE.text(key);
    vec![
        (t("report.origin"), context.origin.clone()),
        (t("app.http"), context.http_status.to_string()),
        (
            t("protocol.response"),
            context
                .http_version
                .map(|version| version.label())
                .unwrap_or(t("protocol.unknown"))
                .to_owned(),
        ),
        (t("auth.mode"), t(context.authentication.key()).to_owned()),
        (t("app.redirects"), context.redirects_followed.to_string()),
        (
            t("compare.redirectLabel"),
            t(if context.redirect_stopped {
                "compare.stopped"
            } else {
                "compare.finished"
            })
            .to_owned(),
        ),
    ]
}

/// What a comparison puts side by side, which names its columns and says what the
/// exit code means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComparisonSides {
    /// Two saved reports in the order they were chosen.
    Files,
    /// A saved baseline, then a saved current report.
    SavedBaseline,
    /// A saved baseline, then the audit that has just run.
    AuditBaseline,
}

impl ComparisonSides {
    /// Title, notice, first column and second column.
    fn keys(self) -> [&'static str; 4] {
        match self {
            Self::Files => [
                "compare.title",
                "import.notice",
                "compare.first",
                "compare.second",
            ],
            Self::SavedBaseline => [
                "compare.baselineTitle",
                "import.notice",
                "compare.baseline",
                "compare.currentReport",
            ],
            Self::AuditBaseline => [
                "compare.baselineTitle",
                "compare.baselineNotice",
                "compare.baseline",
                "compare.thisAudit",
            ],
        }
    }
}

/// Two scans, address by address: the contexts side by side, then only the checks that
/// differ. An address on one side only, or without a report, says so. Against a
/// baseline, a closing summary says how many warnings are new and how many it already had.
pub fn write_comparison(
    out: &mut impl Write,
    result: &ScanComparison,
    sides: ComparisonSides,
    accepted: Option<Judge<'_>>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    let [title, notice, first_side, second_side] = sides.keys();
    style.strong(out, t(title))?;
    writeln!(out)?;
    style.muted(out, t(notice))?;
    writeln!(out)?;
    style.muted(out, t("compare.scope"))?;
    writeln!(out)?;
    let several = result.entries.len() > 1;
    for entry in &result.entries {
        writeln!(out)?;
        if several && let Some(address) = entry_address(entry) {
            style.strong(out, address)?;
            write!(out, "\n\n")?;
        }
        write_entry_comparison(out, entry, [first_side, second_side], accepted, style)?;
    }
    if sides != ComparisonSides::Files {
        let open = accepted.map_or(result.new_warnings, |judge| judge.open_new_warnings(result));
        write_baseline_summary(out, result, open, style)?;
    }
    Ok(())
}

/// The address both sides share, or the one side that lists it.
fn entry_address(entry: &EntryComparison) -> Option<&str> {
    entry
        .second
        .as_ref()
        .or(entry.first.as_ref())
        .map(|side| side.address.as_str())
}

fn write_entry_comparison(
    out: &mut impl Write,
    entry: &EntryComparison,
    sides: [&'static str; 2],
    accepted: Option<Judge<'_>>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    // Accepted warnings are about the scan that has just run, the second side.
    let page = entry.second.as_ref().map(|side| side.address.as_str());
    if let Some(result) = &entry.reports {
        write_contexts(out, result, [t(sides[0]), t(sides[1])], style)?;
        writeln!(out)?;
        if result.changes.is_empty() {
            plain(out, t("compare.noChanges"))?;
            writeln!(out)?;
        } else {
            write_changes(out, result, sides, (page, accepted), style)?;
        }
        return Ok(());
    }
    for (key, side) in sides.into_iter().zip([&entry.first, &entry.second]) {
        style.muted(out, &format!("{}:", t(key)))?;
        write!(out, " ")?;
        match side {
            None => plain(out, t("compare.notListed"))?,
            Some(EntrySide {
                failure: Some(failure),
                ..
            }) => plain(out, &format!("{}: {}", t("scan.notChecked"), t(failure)))?,
            Some(EntrySide { failure: None, .. }) => plain(out, t("compare.checked"))?,
        }
        writeln!(out)?;
    }
    for finding in &entry.unmatched_warnings {
        let judgement = judged(accepted, page, finding);
        write!(out, "{INDENT}")?;
        style.status(out, finding.status, &status_label(finding.status))?;
        write!(out, "  ")?;
        style.strong(out, t(finding.title_key))?;
        write_new_warning_tag(out, judgement, style)?;
        writeln!(out)?;
        if let Some(judgement) = judgement {
            write!(out, "{INDENT}")?;
            write_accepted_line(out, judgement, style)?;
        }
    }
    Ok(())
}

fn write_contexts(
    out: &mut impl Write,
    result: &ReportComparison,
    names: [&str; 2],
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    let first = context_facts(&result.first);
    let second = context_facts(&result.second);
    let labels = first
        .iter()
        .map(|(label, _)| width(label))
        .max()
        .unwrap_or(0)
        + 2;
    let values = first
        .iter()
        .map(|(_, value)| width(value))
        .chain([width(names[0])])
        .max()
        .unwrap_or(0)
        + 2;
    write!(out, "  {}", " ".repeat(labels))?;
    style.strong(out, names[0])?;
    write!(out, "{}", " ".repeat(values - width(names[0])))?;
    style.strong(out, names[1])?;
    writeln!(out)?;
    for ((label, one), (_, two)) in first.iter().zip(&second) {
        write!(out, "  ")?;
        style.muted(out, label)?;
        write!(out, "{}", " ".repeat(labels - width(label)))?;
        plain(out, one)?;
        write!(out, "{}", " ".repeat(values - width(one)))?;
        plain(out, two)?;
        writeln!(out)?;
    }
    if result.context_differs {
        writeln!(out)?;
        style.status(out, Status::Warning, &status_mark(Status::Warning).text)?;
        write!(out, " ")?;
        plain(out, t("compare.differentContext"))?;
        writeln!(out)?;
    }
    Ok(())
}

/// A new warning, said quietly when the project accepts it.
fn write_new_warning_tag(
    out: &mut impl Write,
    judgement: Option<Judgement>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    style.muted(out, "  |  ")?;
    match judgement {
        Some(judgement) if judgement.verdict == Verdict::Accepted => {
            style.muted(out, t("compare.newWarningAccepted"))
        }
        _ => style.status(out, Status::Warning, t("compare.newWarning")),
    }
}

fn write_changes(
    out: &mut impl Write,
    result: &ReportComparison,
    sides: [&'static str; 2],
    (page, accepted): (Option<&str>, Option<Judge<'_>>),
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    style.strong(
        out,
        &t("compare.changed")
            .replace("{count}", &result.changes.len().to_string())
            .replace("{total}", &result.compared.to_string()),
    )?;
    writeln!(out)?;
    for change in &result.changes {
        writeln!(out)?;
        style.strong(out, t(change.first.title_key))?;
        write!(out, "  ")?;
        style.status(out, change.first.status, &status_label(change.first.status))?;
        style.muted(out, "  ->  ")?;
        style.status(
            out,
            change.second.status,
            &status_label(change.second.status),
        )?;
        let judgement = judged(accepted, page, &change.second);
        if change.new_warning {
            write_new_warning_tag(out, judgement, style)?;
        }
        writeln!(out)?;
        for (key, finding) in sides.into_iter().zip([&change.first, &change.second]) {
            write!(out, "{INDENT}")?;
            style.muted(out, &format!("{}:", t(key)))?;
            write!(out, " ")?;
            lines(out, t(finding.detail_key), INDENT.len())?;
            if asks_for_action(finding.status) {
                write!(out, "{INDENT}{INDENT}")?;
                style.muted(out, &format!("{}:", t("finding.nextStep")))?;
                write!(out, " ")?;
                lines(out, t(finding.guidance_key), INDENT.len() * 2)?;
            }
        }
        if let Some(judgement) = judgement {
            write_accepted_line(out, judgement, style)?;
        }
    }
    Ok(())
}

/// The gate result in words: a new warning fails it, unless the project accepts it.
/// A warning the baseline had does not.
fn write_baseline_summary(
    out: &mut impl Write,
    result: &ScanComparison,
    open: usize,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    let (new_warnings, repeated_warnings) = (result.new_warnings, result.repeated_warnings);
    writeln!(out)?;
    let status = if open > 0 {
        Status::Warning
    } else {
        Status::Pass
    };
    style.status(out, status, &status_mark(status).text)?;
    write!(out, " ")?;
    style.strong(
        out,
        &t("compare.newWarnings").replace("{count}", &new_warnings.to_string()),
    )?;
    writeln!(out)?;
    if open < new_warnings {
        write!(out, "  ")?;
        lines(
            out,
            &t("compare.acceptedNew").replace("{count}", &(new_warnings - open).to_string()),
            2,
        )?;
    }
    if repeated_warnings > 0 {
        write!(out, "  ")?;
        lines(
            out,
            &t("compare.repeatedWarnings").replace("{count}", &repeated_warnings.to_string()),
            2,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_off_writes_no_escape_codes_and_colour_on_resets_after_each_run() {
        let mut plain_out = Vec::new();
        Style::new(false)
            .status(&mut plain_out, Status::Warning, "▲ x\u{1b}")
            .unwrap();
        assert_eq!(String::from_utf8(plain_out).unwrap(), "▲ x\u{fffd}");
        let mut painted = Vec::new();
        Style::new(true)
            .status(&mut painted, Status::Pass, "ok")
            .unwrap();
        assert_eq!(String::from_utf8(painted).unwrap(), "\x1b[32mok\x1b[0m");
    }
}
