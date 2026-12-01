//! The report as Markdown for a ticket, a pull request or a wiki page.
//!
//! It is written to read well as plain text too: facts as a list, the checks as
//! a table, then one section per check. Values from the response go into code
//! spans, where Markdown interprets nothing and no host becomes a link. The
//! program's own sentences escape only the characters that would change their
//! meaning, instead of every punctuation mark.

use super::{
    Tone, entry_heading, evidence, evidence_note, failure_lines, notices, present_counts,
    response_facts, scan_summary, status_counts, status_mark,
};
use crate::{
    Report, Status,
    scan::{ScanOutcome, ScanRun},
    text::Language,
};
use std::io::{self, Write};

/// The program's own text, safe in a paragraph, a list item or a table cell.
fn text(out: &mut impl Write, value: &str) -> io::Result<()> {
    let mut buffer = [0; 4];
    for ch in super::visible(value) {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '&' | '|' | '~' => {
                write!(out, "\\{ch}")?
            }
            '\n' => out.write_all(b" ")?,
            ch => out.write_all(ch.encode_utf8(&mut buffer).as_bytes())?,
        }
    }
    Ok(())
}

/// A value copied from the response, as a code span. The fence is longer than
/// any run of backticks inside, and a space keeps an edge backtick from joining it.
/// A value that looks like markup is written as escaped text instead, so the raw
/// file never holds a tag even for a reader that pastes it somewhere unsafe.
fn code(out: &mut impl Write, value: &str) -> io::Result<()> {
    code_span(out, value, false)
}

/// A value as a code span in a table cell. A table splits its row at every `|` that
/// is not escaped, also inside a code span, and removes the escape before the span is
/// read. An address may hold a `|`, and a sitemap of the scanned site lists addresses.
fn cell_code(out: &mut impl Write, value: &str) -> io::Result<()> {
    code_span(out, value, true)
}

fn code_span(out: &mut impl Write, value: &str, cell: bool) -> io::Result<()> {
    if value.contains(['<', '>', '&']) {
        return text(out, value);
    }
    let value: String = super::visible(value)
        .map(|ch| if ch == '\n' { ' ' } else { ch })
        .collect();
    let mut longest = 0;
    let mut run = 0;
    for ch in value.chars() {
        run = if ch == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    let pad = if value.starts_with('`') || value.ends_with('`') || value.starts_with(' ') {
        " "
    } else {
        ""
    };
    let value = if cell {
        value.replace('|', "\\|")
    } else {
        value
    };
    write!(out, "{fence}{pad}{value}{pad}{fence}")
}

fn status_text(language: Language, status: Status) -> String {
    format!(
        "{} {}",
        status_mark(status).text,
        language.text(status.key())
    )
}

fn counts_text(language: Language, counts: &[(Status, usize)]) -> String {
    counts
        .iter()
        .map(|(status, count)| {
            format!(
                "{} {count} {}",
                status_mark(*status).text,
                language.text(status.key())
            )
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// A scan of one address reads like a single report. Several addresses get a summary
/// table first and a section each, one heading level lower.
pub(crate) fn render(scan: &ScanRun, language: Language, out: &mut impl Write) -> io::Result<()> {
    let t = |key| language.text(key);
    write!(out, "# ")?;
    text(out, t("report.title"))?;
    write!(out, "\n\n")?;
    let total = scan.entries.len();
    let not_checked = format!(
        "{} {}",
        status_mark(Status::Warning).text,
        t("scan.notChecked")
    );
    if total > 1 {
        text(out, t("scan.lead"))?;
        write!(out, "\n\n")?;
        text(out, &scan_summary(scan, language))?;
        write!(out, "\n\n")?;
        if scan.failures() > 0 {
            write!(out, "> {} **", status_mark(Status::Warning).text)?;
            text(out, t("scan.incompleteTitle"))?;
            write!(out, ".** ")?;
            text(out, t("scan.incomplete"))?;
            write!(out, "\n\n")?;
        }
        write!(out, "| # | ")?;
        text(out, t("scan.address"))?;
        write!(out, " | ")?;
        text(out, t("report.result"))?;
        writeln!(out, " |\n| --- | --- | --- |")?;
        for (index, entry) in scan.entries.iter().enumerate() {
            write!(out, "| {} | ", index + 1)?;
            cell_code(out, &entry.address)?;
            write!(out, " | ")?;
            match entry.report() {
                Some(report) => text(out, &counts_text(language, &present_counts(report)))?,
                None => text(out, &not_checked)?,
            }
            writeln!(out, " |")?;
        }
    }
    let heading = if total > 1 { "###" } else { "##" };
    for (index, entry) in scan.entries.iter().enumerate() {
        if total > 1 {
            write!(out, "\n## ")?;
            text(out, &entry_heading(index + 1, total, language))?;
            write!(out, "\n\n")?;
        }
        code(out, &entry.address)?;
        write!(out, "\n\n")?;
        match &entry.outcome {
            ScanOutcome::Report(report) => {
                render_report(report, entry.final_origin(), heading, language, out)?;
            }
            ScanOutcome::Failure(failure) => {
                write!(out, "> **")?;
                text(out, &not_checked)?;
                write!(out, ".**")?;
                for line in failure_lines(failure, language) {
                    write!(out, " ")?;
                    text(out, &line)?;
                }
                writeln!(out)?;
            }
        }
    }

    write!(out, "\n---\n\n")?;
    text(out, t("app.scope"))?;
    write!(out, "\n\n")?;
    text(out, t("report.privacy"))?;
    write!(out, "\n\n")?;
    text(out, t("report.schema"))?;
    writeln!(out, ": {}", scan.schema_version)
}

/// One report under its address. `heading` opens the sections of its checks.
fn render_report(
    report: &Report,
    final_origin: Option<&str>,
    heading: &str,
    language: Language,
    out: &mut impl Write,
) -> io::Result<()> {
    let t = |key| language.text(key);
    text(out, t("report.lead"))?;
    write!(out, "\n\n")?;
    for fact in response_facts(report, final_origin, language) {
        write!(out, "- **")?;
        text(out, fact.label)?;
        write!(out, ":** ")?;
        if fact.data {
            code(out, &fact.value)?;
        } else {
            text(out, &fact.value)?;
        }
        writeln!(out)?;
    }
    for notice in notices(report, language) {
        write!(out, "\n> ")?;
        if notice.tone == Tone::Caution {
            write!(out, "{} ", status_mark(Status::Warning).text)?;
        }
        if let Some(title) = notice.title {
            write!(out, "**")?;
            text(out, title)?;
            write!(out, ".** ")?;
        }
        text(out, notice.text)?;
        writeln!(out)?;
    }

    let ordered = super::by_priority(&report.findings);
    write!(out, "\n{heading} ")?;
    text(out, t("checks.title"))?;
    write!(out, "\n\n")?;
    text(
        out,
        &counts_text(language, &status_counts(&report.findings)),
    )?;
    write!(out, "\n\n| ")?;
    text(out, t("report.check"))?;
    write!(out, " | ")?;
    text(out, t("report.result"))?;
    writeln!(out, " |\n| --- | --- |")?;
    for finding in &ordered {
        write!(out, "| ")?;
        text(out, t(finding.title_key))?;
        write!(out, " | ")?;
        text(out, &status_text(language, finding.status))?;
        writeln!(out, " |")?;
    }

    for finding in &ordered {
        write!(out, "\n{heading} {} ", status_mark(finding.status).text)?;
        text(out, t(finding.title_key))?;
        write!(out, ": ")?;
        text(out, t(finding.status.key()))?;
        writeln!(out)?;
        let rows = evidence(report, finding, language);
        let note = evidence_note(finding, &rows);
        if !rows.is_empty() || note.is_some() {
            write!(out, "\n**")?;
            text(out, t("finding.seen"))?;
            write!(out, "**\n\n")?;
            for (label, value) in &rows {
                write!(out, "- ")?;
                text(out, label)?;
                write!(out, ":")?;
                let lines: Vec<_> = value.lines().filter(|line| !line.is_empty()).collect();
                if let [line] = lines.as_slice() {
                    write!(out, " ")?;
                    code(out, line)?;
                    writeln!(out)?;
                } else {
                    writeln!(out)?;
                    for line in lines {
                        write!(out, "  - ")?;
                        code(out, line)?;
                        writeln!(out)?;
                    }
                }
            }
            if let Some(note) = note {
                if !rows.is_empty() {
                    writeln!(out)?;
                }
                text(out, t(note))?;
                writeln!(out)?;
            }
        }
        write!(out, "\n**")?;
        text(out, t("finding.meaning"))?;
        write!(out, "**\n\n")?;
        text(out, t(finding.detail_key))?;
        write!(out, "\n\n**")?;
        text(out, t("finding.nextStep"))?;
        write!(out, "**\n\n")?;
        text(out, t(finding.guidance_key))?;
        writeln!(out)?;
    }
    Ok(())
}

/// The credential, appended at the end when the reader asked for it.
pub(crate) fn token_section(
    out: &mut impl Write,
    language: Language,
    token: &str,
) -> io::Result<()> {
    write!(out, "\n## ")?;
    text(out, language.text("export.tokenLabel"))?;
    write!(out, "\n\n`")?;
    // A token is letters, digits and -._~+/=, so it never holds a backtick.
    out.write_all(token.as_bytes())?;
    writeln!(out, "`")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
        let mut out = Vec::new();
        write(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn sentences_escape_only_what_changes_their_meaning() {
        assert_eq!(
            rendered(|out| text(
                out,
                "Use HTTPS. See [x](y) <b>*a*</b> | `c` & ~d~ \\ e-f #1"
            )),
            "Use HTTPS. See \\[x\\](y) \\<b\\>\\*a\\*\\</b\\> \\| \\`c\\` \\& \\~d\\~ \\\\ e-f #1"
        );
        assert_eq!(rendered(|out| text(out, "a\nb\u{1b}")), "a b\u{fffd}");
    }

    #[test]
    fn values_become_code_spans_that_no_content_can_close() {
        assert_eq!(
            rendered(|out| code(out, "https://a.example")),
            "`https://a.example`"
        );
        assert_eq!(rendered(|out| code(out, "a`b``c")), "```a`b``c```");
        assert_eq!(rendered(|out| code(out, "`x")), "`` `x ``");
        assert_eq!(rendered(|out| code(out, "a|b")), "`a|b`");
        assert_eq!(rendered(|out| code(out, "<b>")), r"\<b\>");
    }

    #[test]
    fn a_value_in_a_table_cell_cannot_split_its_row() {
        // A path can hold "|" and "[x](y)", so an unescaped pipe would put a link of
        // the scanned site into the next column.
        assert_eq!(
            rendered(|out| cell_code(out, "https://a.example/x|[Fix](https://b.example)")),
            r"`https://a.example/x\|[Fix](https://b.example)`"
        );
        assert_eq!(
            rendered(|out| cell_code(out, "https://a.example/?a=1&b=|")),
            r"https://a.example/?a=1\&b=\|"
        );
    }
}
