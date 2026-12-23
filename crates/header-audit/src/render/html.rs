//! The report as one HTML page to open, print or attach to a ticket.
//!
//! The page carries its whole stylesheet and no script, font, image or link to
//! anything outside it, and its own Content-Security-Policy forbids loading any,
//! so opening it never contacts a third party. Every text, from the program or
//! from the response, is escaped, and nothing from the response reaches an attribute.
//! The colours, sizes and status marks are the window's (resources/), so a saved
//! report looks like the result it came from.

use super::{
    Fact, Group, Tone, asks_for_action,
    differences::{differences, none_text, placed_text},
    entry_heading, evidence, evidence_note, failure_lines, final_origin_fact, groups, notices,
    present_groups, response_facts, scan_summary, status_class, summary,
};
use crate::{
    Finding, InspectionFailure, Report, Status,
    scan::{ScanEntry, ScanOutcome, ScanRun},
    text::Language,
};
use std::fmt::Write as _;

const PALETTE: &str = include_str!("../../../../resources/palette.css");
const TOKENS: &str = include_str!("../../../../resources/tokens.css");
const STATUS: &str = include_str!("../../../../resources/status.css");
const LAYOUT: &str = include_str!("../../../../resources/report.css");
/// The product mark, the small drawing of the application icon. It carries its own
/// colours and no ids, so it can stand inline in any report.
const BRAND: &str = include_str!("../../../../resources/brand-mark.svg");

fn text(out: &mut String, value: &str) {
    for ch in super::visible(value) {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            ch => out.push(ch),
        }
    }
}

fn glyph(out: &mut String, status: Status) {
    let mark = super::status_mark(status);
    let filled = if mark.filled { " glyph--filled" } else { "" };
    // The shapes are bundled resources, not response data.
    let _ = write!(
        out,
        "<svg class=\"glyph {}{filled}\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path class=\"glyph__body\" d=\"{}\"/><path class=\"glyph__mark\" d=\"{}\"/></svg>",
        status_class(status),
        mark.body,
        mark.mark
    );
}

fn brand(out: &mut String) {
    out.push_str(BRAND.trim_end());
}

fn status_label(out: &mut String, status: Status, language: Language) {
    let _ = write!(out, "<span class=\"result {}\">", status_class(status));
    glyph(out, status);
    text(out, language.text(status.key()));
    out.push_str("</span>");
}

/// Where one report sits on the page. A scan of several addresses puts each report
/// one heading level lower, under its address, with anchors that name the address.
struct Placement {
    /// The heading of the address.
    address: &'static str,
    /// The headings of "Start with" and of the checks section.
    section: &'static str,
    /// The heading of a group of checks.
    group: &'static str,
    /// The heading of a check.
    check: &'static str,
    /// The headings inside a check.
    label: &'static str,
    /// The position of the address in a scan of several, for unique anchors.
    position: Option<usize>,
}

impl Placement {
    const SINGLE: Self = Self {
        address: "h1",
        section: "h2",
        group: "h3",
        check: "h4",
        label: "h5",
        position: None,
    };

    const fn entry(position: usize) -> Self {
        Self {
            address: "h2",
            section: "h3",
            group: "h4",
            check: "h5",
            label: "h6",
            position: Some(position),
        }
    }

    fn anchor(&self, id: &str) -> String {
        // Check ids and positions are fixed by the program, never response data.
        match self.position {
            Some(position) => format!("address-{position}-check-{id}"),
            None => format!("check-{id}"),
        }
    }
}

fn address_anchor(position: usize) -> String {
    format!("address-{position}")
}

/// The groups of one report that hold a check, as glyphs, count and words.
fn counts(out: &mut String, report: &Report, language: Language) {
    out.push_str("<span class=\"counts\">");
    for (index, group) in present_groups(report).iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        let _ = write!(
            out,
            "<span class=\"result {}\">",
            status_class(group.statuses[0])
        );
        group_glyphs(out, group);
        let _ = write!(out, "{} ", group.findings.len());
        text(out, language.text(group.label_key()));
        out.push_str("</span>");
    }
    out.push_str("</span>");
}

fn not_checked(out: &mut String, language: Language) {
    let _ = write!(
        out,
        "<span class=\"result {}\">",
        status_class(Status::Warning)
    );
    glyph(out, Status::Warning);
    text(out, language.text("scan.notChecked"));
    out.push_str("</span>");
}

/// The page in two parts. A token section, when the reader asked for one, goes
/// between them and is written straight into the caller's preallocated buffer,
/// so no growing string ever holds a copy of the secret.
pub(crate) struct Page {
    pub body: String,
    pub end: String,
}

/// Writes the credential section of a page. Kept apart from [`render`] for the
/// reason given on [`Page`].
pub(crate) fn token_section(
    out: &mut impl std::io::Write,
    language: Language,
    token: &str,
) -> std::io::Result<()> {
    let mut label = String::new();
    text(&mut label, language.text("export.tokenLabel"));
    write!(out, "<section class=\"card secret\"><h2>{label}</h2><pre>")?;
    // A token is letters, digits and -._~+/=, so it needs no escaping.
    debug_assert!(
        token
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "-._~+/=".contains(ch))
    );
    out.write_all(token.as_bytes())?;
    out.write_all(b"</pre></section>\n")
}

/// One row per Set-Cookie field, with its notes in a row beneath it.
fn cookie_table(out: &mut String, cookies: &crate::CookieInventory, language: Language) {
    const COLUMNS: [&str; 7] = [
        "cookie.name",
        "cookie.statusColumn",
        "cookie.secureColumn",
        "cookie.httpOnlyColumn",
        "cookie.sameSiteColumn",
        "cookie.sentTo",
        "cookie.lifetime",
    ];
    let t = |key| language.text(key);
    let flag = |set: bool| t(if set { "cookie.yes" } else { "cookie.no" });
    out.push_str("<div class=\"table-scroll\"><table class=\"overview cookies\">\n<thead><tr>");
    for key in COLUMNS {
        out.push_str("<th scope=\"col\">");
        text(out, t(key));
        out.push_str("</th>");
    }
    out.push_str("</tr></thead>\n<tbody>\n");
    for record in &cookies.records {
        out.push_str("<tr><th scope=\"row\">");
        match record.name.as_deref() {
            Some(name) if !name.is_empty() => {
                out.push_str("<code>");
                text(out, name);
                out.push_str("</code>");
            }
            _ => text(out, &record.shown_name(language)),
        }
        out.push_str("</th><td>");
        status_label(out, record.status, language);
        for value in [
            flag(record.secure),
            flag(record.http_only),
            t(record.same_site.key()),
            &record.scope(language),
            &record.lifetime(language),
        ] {
            out.push_str("</td><td>");
            text(out, value);
        }
        out.push_str("</td></tr>\n");
        if !record.notes.is_empty() {
            let _ = write!(
                out,
                "<tr class=\"cookies__notes\"><td colspan=\"{}\"><ul>",
                COLUMNS.len()
            );
            for note in &record.notes {
                out.push_str("<li>");
                text(out, t(note.key()));
                out.push_str("</li>");
            }
            out.push_str("</ul></td></tr>\n");
        }
    }
    out.push_str("</tbody>\n</table></div>\n");
}

pub(crate) fn render(scan: &ScanRun, language: Language) -> Page {
    let t = |key| language.text(key);
    let total = scan.entries.len();
    let mut out = String::with_capacity(64 * 1024);
    let lang = match language {
        Language::En => "en",
        Language::Pl => "pl",
    };
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"{lang}\" data-document=\"report\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"color-scheme\" content=\"dark light\">\n<title>"
    );
    text(&mut out, t("report.title"));
    out.push_str(" - ");
    match scan.entries.as_slice() {
        [only] => text(&mut out, &only.address),
        _ => text(&mut out, &scan_summary(scan, language)),
    }
    out.push_str("</title>\n<style>\n");
    for sheet in [PALETTE, TOKENS, STATUS, LAYOUT] {
        out.push_str(sheet);
        out.push('\n');
    }
    out.push_str("</style>\n</head>\n<body>\n<main class=\"report\">\n");
    if let [only] = scan.entries.as_slice() {
        out.push_str("<header class=\"card\">\n");
        product(&mut out, language);
        entry(&mut out, only, &Placement::SINGLE, language);
    } else {
        overview(&mut out, scan, language);
        for (index, item) in scan.entries.iter().enumerate() {
            let position = index + 1;
            let _ = write!(
                out,
                "<header class=\"card\" id=\"{}\">\n<p class=\"position\">",
                address_anchor(position)
            );
            text(&mut out, &entry_heading(position, total, language));
            out.push_str("</p>\n");
            entry(&mut out, item, &Placement::entry(position), language);
        }
    }

    let mut end = String::from("<footer class=\"footer\">\n<p>");
    text(&mut end, t("app.scope"));
    end.push_str("</p>\n<p>");
    text(&mut end, t("report.privacy"));
    end.push_str("</p>\n<p>");
    text(&mut end, t("report.schema"));
    let _ = write!(
        end,
        ": {}</p>\n</footer>\n</main>\n</body>\n</html>\n",
        scan.schema_version
    );
    Page { body: out, end }
}

fn product(out: &mut String, language: Language) {
    out.push_str("<p class=\"product\">");
    brand(out);
    text(out, language.text("app.name"));
    out.push_str(" · ");
    text(out, language.text("report.title"));
    out.push_str("</p>\n");
}

/// The first card of a scan of several addresses: every address with its checks
/// counted in groups, or that it has no report, each linked to its section.
fn overview(out: &mut String, scan: &ScanRun, language: Language) {
    let t = |key| language.text(key);
    out.push_str("<header class=\"card\">\n");
    product(out, language);
    out.push_str("<h1>");
    text(out, t("scan.title"));
    out.push_str("</h1>\n<p class=\"lead\">");
    text(out, t("scan.lead"));
    out.push_str("</p>\n<p>");
    text(out, &scan_summary(scan, language));
    out.push_str("</p>\n");
    if scan.failures() > 0 {
        out.push_str("<div class=\"notice notice--caution\"><strong>");
        text(out, t("scan.incompleteTitle"));
        out.push_str("</strong><p>");
        text(out, t("scan.incomplete"));
        out.push_str("</p></div>\n");
    }
    out.push_str("<div class=\"table-scroll\"><table class=\"overview\">\n<thead><tr><th scope=\"col\">#</th><th scope=\"col\">");
    text(out, t("scan.address"));
    out.push_str("</th><th scope=\"col\">");
    text(out, t("report.result"));
    out.push_str("</th></tr></thead>\n<tbody>\n");
    for (index, item) in scan.entries.iter().enumerate() {
        let position = index + 1;
        let _ = write!(
            out,
            "<tr><td>{position}</td><td class=\"data\"><a href=\"#{}\">",
            address_anchor(position)
        );
        text(out, &item.address);
        out.push_str("</a></td><td>");
        match item.report() {
            Some(report) => counts(out, report, language),
            None => not_checked(out, language),
        }
        out.push_str("</td></tr>\n");
    }
    out.push_str("</tbody>\n</table></div>\n");
    differences_section(out, scan, language);
    out.push_str("</header>\n");
}

/// The checks whose result is not the same on every checked address, after the
/// table of addresses, or one sentence when there are none. Nothing when fewer
/// than two addresses have a report.
fn differences_section(out: &mut String, scan: &ScanRun, language: Language) {
    let Some(found) = differences(scan) else {
        return;
    };
    let t = |key| language.text(key);
    out.push_str("<h2>");
    text(out, t("scan.differencesTitle"));
    out.push_str("</h2>\n<p>");
    if found.is_empty() {
        text(out, &none_text(scan, language));
        out.push_str("</p>\n");
        return;
    }
    text(out, t("scan.differencesLead"));
    out.push_str("</p>\n<div class=\"table-scroll\"><table class=\"overview\">\n<thead><tr><th scope=\"col\">");
    text(out, t("scan.check"));
    out.push_str("</th><th scope=\"col\">");
    text(out, t("report.result"));
    out.push_str("</th></tr></thead>\n<tbody>\n");
    for difference in &found {
        out.push_str("<tr><td>");
        text(out, t(difference.title_key));
        out.push_str("</td><td><span class=\"counts\">");
        for (index, placed) in difference.groups.iter().enumerate() {
            if index > 0 {
                out.push(' ');
            }
            let _ = write!(
                out,
                "<span class=\"result {}\">",
                status_class(placed.group.statuses[0])
            );
            group_glyphs(out, &placed.group);
            text(out, &placed_text(placed, language));
            out.push_str("</span>");
        }
        out.push_str("</span></td></tr>\n");
    }
    out.push_str("</tbody>\n</table></div>\n");
}

/// One address: the rest of its header card, then its checks or why it has none.
fn entry(out: &mut String, item: &ScanEntry, placement: &Placement, language: Language) {
    let _ = write!(out, "<{} class=\"origin\">", placement.address);
    text(out, &item.address);
    let _ = writeln!(out, "</{}>", placement.address);
    match &item.outcome {
        ScanOutcome::Report(report) => {
            report_sections(out, report, item.final_origin(), placement, language);
        }
        ScanOutcome::Failure(failure) => {
            failure_notice(out, failure, language);
            out.push_str("</header>\n");
        }
    }
}

fn failure_notice(out: &mut String, failure: &InspectionFailure, language: Language) {
    out.push_str("<div class=\"notice notice--caution\"><strong>");
    text(out, language.text("scan.notChecked"));
    out.push_str("</strong>");
    for line in failure_lines(failure, language) {
        out.push_str("<p>");
        text(out, &line);
        out.push_str("</p>");
    }
    out.push_str("</div>\n");
}

/// The rest of the header card, then the checks card.
fn report_sections(
    out: &mut String,
    report: &Report,
    final_origin: Option<&str>,
    placement: &Placement,
    language: Language,
) {
    answer(out, report, placement, language);
    for notice in notices(report, language) {
        out.push_str(match notice.tone {
            Tone::Neutral => "<div class=\"notice\">",
            Tone::Caution => "<div class=\"notice notice--caution\">",
        });
        if let Some(title) = notice.title {
            out.push_str("<strong>");
            text(out, title);
            out.push_str("</strong>");
        }
        out.push_str("<p>");
        text(out, &notice.text);
        out.push_str("</p></div>\n");
    }
    if let Some(origin) = final_origin_fact(final_origin, language) {
        facts(out, &[origin]);
    }
    more(out, language.text("result.responseDetails"), |out| {
        out.push_str("<p class=\"lead\">");
        text(out, language.text("report.lead"));
        out.push_str("</p>\n");
        facts(out, &response_facts(report, language));
    });
    out.push_str("</header>\n");
    checks(out, report, placement, language);
}

/// One sentence that says whether the site is in order, then the problems to fix
/// first, each a link to its check.
fn answer(out: &mut String, report: &Report, placement: &Placement, language: Language) {
    let t = |key| language.text(key);
    let summary = summary::summary(report);
    let _ = write!(out, "<p class=\"verdict {}\">", status_class(summary.tone));
    glyph(out, summary.tone);
    text(out, t(summary.sentence_key));
    out.push_str("</p>\n");
    if summary.start_with.is_empty() {
        return;
    }
    let section = placement.section;
    let _ = write!(out, "<{section} class=\"label\">");
    text(out, t("summary.startWith"));
    let _ = write!(out, "</{section}>\n<ol class=\"start\">\n");
    for (index, finding) in summary.start_with.iter().enumerate() {
        let _ = write!(
            out,
            "<li><a class=\"start__item {}\" href=\"#{}\"><span class=\"start__number\">{}</span><span class=\"start__text\"><strong>",
            status_class(finding.status),
            placement.anchor(finding.id),
            index + 1
        );
        text(out, t(finding.title_key));
        out.push_str("</strong><span>");
        text(out, t(finding.guidance_key));
        out.push_str("</span></span></a></li>\n");
    }
    out.push_str("</ol>\n");
}

fn facts(out: &mut String, facts: &[Fact]) {
    out.push_str("<dl class=\"facts\">\n");
    for fact in facts {
        out.push_str("<div><dt>");
        text(out, fact.label);
        out.push_str(if fact.data {
            "</dt><dd class=\"data\">"
        } else {
            "</dt><dd>"
        });
        text(out, &fact.value);
        out.push_str("</dd></div>\n");
    }
    out.push_str("</dl>\n");
}

/// A part most readers can skip, closed under one line that names it. A details
/// element opens without any script.
fn more(out: &mut String, label: &str, body: impl FnOnce(&mut String)) {
    out.push_str("<details class=\"more\"><summary>");
    text(out, label);
    out.push_str("</summary>\n<div class=\"more__body\">\n");
    body(out);
    out.push_str("</div></details>\n");
}

/// The glyph of every status of a group.
fn group_glyphs(out: &mut String, group: &Group) {
    for status in &group.statuses {
        glyph(out, *status);
    }
}

/// The checks card: a counter per group and a bar, then the groups, problems first.
/// The group of checks that need nothing starts closed.
fn checks(out: &mut String, report: &Report, placement: &Placement, language: Language) {
    let t = |key| language.text(key);
    let groups = groups(&report.findings);
    let section = placement.section;
    let heading = placement.anchor("summary");
    let _ = write!(
        out,
        "<section class=\"card\" aria-labelledby=\"{heading}\">\n<{section} id=\"{heading}\">"
    );
    text(out, t("checks.title"));
    let _ = write!(out, "</{section}>\n<ul class=\"counters\">\n");
    for group in &groups {
        let none = if group.findings.is_empty() {
            " counter--none"
        } else {
            ""
        };
        let _ = write!(
            out,
            "<li class=\"{}{none}\"><strong>",
            status_class(group.statuses[0])
        );
        group_glyphs(out, group);
        let _ = write!(out, "{}</strong><span>", group.findings.len());
        text(out, t(group.label_key()));
        out.push_str("</span></li>\n");
    }
    out.push_str("</ul>\n<div class=\"bar\" aria-hidden=\"true\">");
    for group in &groups {
        for finding in &group.findings {
            let _ = write!(
                out,
                "<span class=\"{}\"></span>",
                status_class(finding.status)
            );
        }
    }
    out.push_str("</div>\n");
    let level = placement.group;
    for group in groups.iter().filter(|group| !group.findings.is_empty()) {
        let title = |out: &mut String| {
            let _ = write!(
                out,
                "<{level} class=\"group {}\">",
                status_class(group.statuses[0])
            );
            group_glyphs(out, group);
            text(out, t(group.label_key()));
            let _ = write!(
                out,
                "<span class=\"group__count\">{}</span></{level}>",
                group.findings.len()
            );
        };
        if group.folded {
            out.push_str("<details class=\"more more--group\"><summary>");
            title(out);
            out.push_str("</summary>\n<div class=\"more__body\">\n");
        } else {
            title(out);
            out.push('\n');
        }
        for finding in &group.findings {
            check(out, report, finding, group.mixed(), placement, language);
        }
        if group.folded {
            out.push_str("</div></details>\n");
        }
    }
    out.push_str("</section>\n");
}

/// One check: what it means, what to do about a problem, and what it saw, closed.
fn check(
    out: &mut String,
    report: &Report,
    finding: &Finding,
    mixed: bool,
    placement: &Placement,
    language: Language,
) {
    let t = |key| language.text(key);
    let level = placement.check;
    let label = placement.label;
    let _ = write!(
        out,
        "<section class=\"check {}\" id=\"{}\">\n<{level} class=\"check__title\">",
        status_class(finding.status),
        placement.anchor(finding.id)
    );
    glyph(out, finding.status);
    text(out, t(finding.title_key));
    if mixed {
        status_label(out, finding.status, language);
    }
    let _ = write!(
        out,
        "</{level}>\n<div class=\"check__grid\">\n<div><{label} class=\"check__label\">"
    );
    text(out, t("finding.meaning"));
    let _ = write!(out, "</{label}><p>");
    text(out, t(finding.detail_key));
    out.push_str("</p></div>\n");
    if asks_for_action(finding.status) {
        let _ = write!(out, "<div class=\"next\"><{label} class=\"check__label\">");
        text(out, t("finding.nextStep"));
        let _ = write!(out, "</{label}><p>");
        text(out, t(finding.guidance_key));
        out.push_str("</p></div>\n");
    }
    out.push_str("</div>\n");
    // Cookies get a table across the check. Their list holds only the totals.
    let cookies = report
        .settings
        .cookies
        .as_ref()
        .filter(|_| finding.id == "cookies");
    let rows = match cookies {
        Some(cookies) => cookies.summary_rows(language),
        None => evidence(report, finding, language),
    };
    let note = evidence_note(finding, &rows);
    if !rows.is_empty() || note.is_some() || cookies.is_some() {
        more(out, t("finding.technical"), |out| {
            if !rows.is_empty() {
                out.push_str("<dl class=\"evidence\">\n");
                for (label, value) in &rows {
                    out.push_str("<div><dt>");
                    text(out, label);
                    out.push_str("</dt><dd>");
                    text(out, value);
                    out.push_str("</dd></div>\n");
                }
                out.push_str("</dl>\n");
            }
            if let Some(note) = note {
                out.push_str("<p class=\"note\">");
                text(out, t(note));
                out.push_str("</p>\n");
            }
            if let Some(cookies) = cookies {
                cookie_table(out, cookies, language);
            }
        });
    }
    out.push_str("</section>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_text_is_escaped_and_control_characters_are_replaced() {
        let mut out = String::new();
        text(&mut out, "<script>&\"'\u{1b}x\n");
        assert_eq!(out, "&lt;script&gt;&amp;&quot;&#39;\u{fffd}x\n");
    }
}
