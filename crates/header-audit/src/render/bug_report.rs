//! One problem as a bug report: Markdown to paste into a ticket, for somebody who
//! did not run the scan and may not have the program.
//!
//! It says where the problem is, what it means, what to do, what the check saw, how to
//! see it without the program and how to check the fix. The desktop window and the
//! command line write the same text. How a problem can be seen is settled for each
//! check in resources/checks.json (`see`).
//!
//! An address may come from the scanned site, whose sitemap and links name pages, and
//! here it goes into a command that somebody pastes into a terminal. See [`quoted`].

use super::{
    asks_for_action, evidence, evidence_note, final_origin_fact,
    markdown::{code, evidence_rows, fact, notice, text},
    notices, priority, status_mark,
};
use crate::{
    Finding, ObservedSettings, Report,
    auth::RequestAuthentication,
    caa::CaaEnd,
    checks::{self, See},
    cors_probe::{CorsTest, OTHER_SITE},
    scan::{ScanEntry, ScanRun},
    text::Language,
};
use std::{
    cmp::Reverse,
    io::{self, Write},
};

/// Where the program comes from, for a reader who does not have it.
pub const SOURCE_PAGE: &str = env!("CARGO_PKG_REPOSITORY");

/// What the check saw takes at most this many bytes. A ticket is read by a person, and
/// a long policy would push the rest out of sight. The full report keeps everything.
const MAX_EVIDENCE_BYTES: usize = 8_192;

/// A problem one check found, with every address of the scan that has it.
struct Problem<'a> {
    finding: &'a Finding,
    places: Vec<Place<'a>>,
}

#[derive(Clone, Copy)]
struct Place<'a> {
    entry: &'a ScanEntry,
    report: &'a Report,
}

/// Whether a result is worth a bug report: something to fix or to look at. A result that
/// only says that the check could not judge the site is no bug of the site.
fn reportable(finding: &Finding) -> bool {
    asks_for_action(finding.status) && checks::is_judged(finding.detail_key)
}

/// The problems `check` found, the most serious first. The same result at several
/// addresses is one problem.
fn problems<'a>(scan: &'a ScanRun, check: &str) -> Vec<Problem<'a>> {
    let mut problems: Vec<Problem> = Vec::new();
    for entry in &scan.entries {
        let Some(report) = entry.report() else {
            continue;
        };
        let place = Place { entry, report };
        let found = report.findings.iter();
        for finding in found.filter(|finding| finding.id == check && reportable(finding)) {
            let same = |problem: &&mut Problem| {
                problem.finding.detail_key == finding.detail_key
                    && problem.finding.status == finding.status
            };
            match problems.iter_mut().find(same) {
                Some(problem) => problem.places.push(place),
                None => problems.push(Problem {
                    finding,
                    places: vec![place],
                }),
            }
        }
    }
    problems.sort_by_key(|problem| {
        let finding = problem.finding;
        (
            priority(finding.status),
            Reverse(checks::weight(finding.detail_key)),
        )
    });
    problems
}

/// A bug report for each problem `check` found in the scan, one after another. `None`
/// when it found nothing to fix and nothing worth a look. `imported` tells that the
/// scan was read from a file.
pub fn for_check(
    scan: &ScanRun,
    check: &str,
    imported: bool,
    language: Language,
) -> Option<String> {
    let problems = problems(scan, check);
    let reports: Vec<_> = problems
        .iter()
        .map(|problem| written(scan, problem, imported, language))
        .collect();
    (!reports.is_empty()).then(|| reports.join("\n---\n\n"))
}

/// The bug report for what `check` found at the address with this place in the scan.
/// That address comes first, and the others with the same problem after it.
pub fn for_address(
    scan: &ScanRun,
    index: usize,
    check: &str,
    imported: bool,
    language: Language,
) -> Option<String> {
    let entry = scan.entries.get(index)?;
    let here = |place: &Place| std::ptr::eq(place.entry, entry);
    let mut problem = problems(scan, check)
        .into_iter()
        .find(|problem| problem.places.iter().any(here))?;
    problem.places.sort_by_key(|place| !here(place));
    Some(written(scan, &problem, imported, language))
}

fn written(scan: &ScanRun, problem: &Problem, imported: bool, language: Language) -> String {
    let mut out = Vec::new();
    write_problem(scan, problem, imported, language, &mut out)
        .expect("writing to memory does not fail");
    String::from_utf8_lossy(&out).into_owned()
}

fn write_problem(
    scan: &ScanRun,
    problem: &Problem,
    imported: bool,
    language: Language,
    out: &mut impl Write,
) -> io::Result<()> {
    let t = |key| language.text(key);
    let finding = problem.finding;
    let first = problem.places[0];
    write!(out, "## ")?;
    text(out, t(finding.title_key))?;
    write!(out, "\n\n{} **", status_mark(finding.status).text)?;
    text(out, t(finding.status.key()))?;
    writeln!(out, "**")?;
    write_places(scan, problem, language, out)?;
    for (label, value) in [
        ("finding.meaning", finding.detail_key),
        ("finding.nextStep", finding.guidance_key),
    ] {
        heading(out, t(label))?;
        text(out, t(value))?;
        writeln!(out)?;
    }
    write_evidence(problem, language, out)?;
    if let Some(steps) = steps(finding, first) {
        heading(out, t("bugReport.howToSee"))?;
        text(out, t(steps.text))?;
        if steps.redirected {
            write!(out, " ")?;
            text(out, t("bugReport.lastHeaders"))?;
        }
        writeln!(out)?;
        let lines = steps.lines(language);
        block(out, &lines)?;
        if lines.iter().any(|line| line.starts_with("curl ")) {
            writeln!(out)?;
            text(out, t("bugReport.windowsCurl"))?;
            writeln!(out)?;
        }
    }
    heading(out, t("bugReport.howToCheck"))?;
    let after = [
        ("check", t(finding.title_key).to_owned()),
        ("warning", t("status.warning").to_owned()),
        ("review", t("status.review").to_owned()),
    ];
    text(out, &language.filled("bugReport.scanAgain", after))?;
    writeln!(out)?;
    block(out, &[scan_command(problem)])?;
    let made_by = if imported {
        "bugReport.fromFile"
    } else {
        "bugReport.madeBy"
    };
    writeln!(out)?;
    let version = [("version", env!("CARGO_PKG_VERSION").to_owned())];
    text(out, &language.filled(made_by, version))?;
    writeln!(out, " {SOURCE_PAGE}")
}

/// The addresses with the problem, and what else the reader must know about them.
fn write_places(
    scan: &ScanRun,
    problem: &Problem,
    language: Language,
    out: &mut impl Write,
) -> io::Result<()> {
    heading(out, language.text("bugReport.where"))?;
    for place in &problem.places {
        write!(out, "- ")?;
        code(out, &place.entry.address)?;
        writeln!(out)?;
    }
    let first = problem.places[0];
    if let Some(origin) = final_origin_fact(first.entry.final_origin(), language) {
        fact(out, &origin)?;
    }
    if scan.failures() > 0 {
        let counts = [
            ("failed", scan.failures().to_string()),
            ("total", scan.entries.len().to_string()),
        ];
        writeln!(out)?;
        text(out, &language.filled("bugReport.notChecked", counts))?;
        writeln!(out)?;
    }
    for item in notices(first.report, language) {
        notice(out, &item)?;
    }
    Ok(())
}

/// What the check saw at the first address, up to a length a ticket can hold.
fn write_evidence(problem: &Problem, language: Language, out: &mut impl Write) -> io::Result<()> {
    let rows = evidence(problem.places[0].report, problem.finding, language);
    let note = evidence_note(problem.finding, &rows);
    if rows.is_empty() {
        return Ok(());
    }
    heading(
        out,
        language.text(if problem.places.len() > 1 {
            "bugReport.seenAt"
        } else {
            "bugReport.seen"
        }),
    )?;
    let (rows, left_out) = shortened(rows);
    evidence_rows(out, &rows)?;
    if left_out > 0 {
        let count = [("count", left_out.to_string())];
        writeln!(out)?;
        text(out, &language.filled("bugReport.shortened", count))?;
        writeln!(out)?;
    }
    if let Some(note) = note {
        writeln!(out)?;
        text(out, language.text(note))?;
        writeln!(out)?;
    }
    Ok(())
}

/// The rows that fit into the budget, and how many lines of the others were left out.
/// A row that does not fit whole keeps the lines that do. The first line always stays.
fn shortened(rows: Vec<(String, String)>) -> (Vec<(String, String)>, usize) {
    let mut left = MAX_EVIDENCE_BYTES;
    let mut left_out = 0;
    let mut kept: Vec<(String, String)> = Vec::new();
    for (label, value) in rows {
        let mut lines = Vec::new();
        for line in value.lines().filter(|line| !line.is_empty()) {
            let first = kept.is_empty() && lines.is_empty();
            // Once a line was left out, so is everything after it.
            if left_out > 0 || (line.len() > left && !first) {
                left_out += 1;
                continue;
            }
            left = left.saturating_sub(line.len());
            lines.push(line);
        }
        if !lines.is_empty() {
            kept.push((label, lines.join("\n")));
        }
    }
    (kept, left_out)
}

fn heading(out: &mut impl Write, value: &str) -> io::Result<()> {
    write!(out, "\n### ")?;
    text(out, value)?;
    write!(out, "\n\n")
}

/// Lines to copy into a terminal or a browser. They hold no backtick and no line break,
/// see [`quoted`] and [`dns_name`], so nothing in them closes the block.
fn block(out: &mut impl Write, lines: &[String]) -> io::Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    writeln!(out, "\n```\n{}\n```", lines.join("\n"))
}

/// How somebody without the program can see the problem.
struct Steps {
    text: &'static str,
    /// The page redirects, so a terminal shows the headers of every step.
    redirected: bool,
    lines: Vec<String>,
    /// The request carried a token, so the reader has to put one into the command.
    token: bool,
}

impl Steps {
    fn new(text: &'static str, lines: Vec<String>) -> Self {
        Self {
            text,
            redirected: false,
            lines,
            token: false,
        }
    }

    fn lines(&self, language: Language) -> Vec<String> {
        let place = language.text("bugReport.tokenPlace");
        self.lines
            .iter()
            .map(|line| match self.token {
                true => format!("{line} -H \"Authorization: Bearer {place}\""),
                false => line.clone(),
            })
            .collect()
    }
}

fn steps(finding: &Finding, place: Place) -> Option<Steps> {
    let settings = &place.report.settings;
    let address = &place.entry.address;
    let page = |text, shown: &str| {
        // The audit follows redirects within the site, and curl has to do the same.
        let redirected = place.report.redirects_followed > 0 && !place.report.redirect_stopped;
        let follow = if redirected { "L" } else { "" };
        Steps {
            redirected,
            token: place.report.authentication == RequestAuthentication::Bearer,
            ..Steps::new(
                text,
                vec![format!("curl -sS{follow}{shown} {}", quoted(address))],
            )
        }
    };
    Some(match checks::see(finding.id) {
        See::Headers => page("bugReport.seeHeaders", HEADERS_ONLY),
        See::HeadersAndHtml => page("bugReport.seeHeadersAndHtml", "i"),
        See::Cors => Steps::new(
            "bugReport.seeCors",
            vec![cors_command(finding, settings, address)],
        ),
        See::Redirect => {
            let first = settings.http_entry.as_ref()?.steps.first()?;
            let command = format!("curl -sSL{HEADERS_ONLY} {}", quoted(&first.address));
            Steps::new("bugReport.seeRedirect", vec![command])
        }
        See::SecurityTxt => {
            let file = &settings.security_txt.as_ref()?.address;
            Steps::new(
                "bugReport.seeSecurityTxt",
                vec![format!("curl -sSi {}", quoted(file))],
            )
        }
        See::Dns => Steps::new("bugReport.seeDns", dns_commands(finding, place)?),
        See::PreloadList => {
            let host = dns_name(&settings.preload_list.as_ref()?.host)?;
            let page = format!("https://hstspreload.org/?domain={host}");
            Steps::new("bugReport.seePreloadList", vec![page])
        }
        See::ExposedFiles => Steps::new("bugReport.seeExposedFiles", Vec::new()),
        See::Console => Steps::new("bugReport.seeConsole", Vec::new()),
        See::Source => Steps::new("bugReport.seeSource", Vec::new()),
        See::Scan => return None,
    })
}

/// The options of curl that ask with GET, like the audit and a browser, and print only
/// the headers. Dropping the page into /dev/null would work the same way, but curl of
/// Windows takes that for a file (measured 2026-12-23 with 8.23.0).
const HEADERS_ONLY: &str = "I -X GET";

/// The request of the CORS check that got the answer: from the kind of site the result
/// is about, or the question before a change. An unrelated site shows the rest.
fn cors_command(finding: &Finding, settings: &ObservedSettings, address: &str) -> String {
    let about = |start: &str| finding.detail_key.starts_with(start);
    let test = if about("detail.corsProbePrefix") {
        CorsTest::Prefix
    } else if about("detail.corsProbeHttp") {
        CorsTest::Http
    } else if about("detail.corsNull") {
        CorsTest::Null
    } else {
        CorsTest::OtherSite
    };
    let answers = settings.cors_probe.iter().flat_map(|probe| &probe.answers);
    let origin = answers
        .filter(|answer| answer.test == test)
        .map(|answer| answer.origin.as_str())
        .next()
        .unwrap_or(OTHER_SITE);
    let address = quoted(address);
    if about("detail.corsPreflight") {
        return format!(
            "curl -sSI -X OPTIONS -H \"Origin: {OTHER_SITE}\" \
             -H \"Access-Control-Request-Method: POST\" \
             -H \"Access-Control-Request-Headers: content-type\" {address}"
        );
    }
    // An origin is a scheme, a host and a port, or the word null.
    let origin = quoted(origin);
    let origin = origin.trim_matches('"');
    format!("curl -sS{HEADERS_ONLY} -H \"Origin: {origin}\" {address}")
}

/// The questions to the DNS a check asked. `None` without an answer to describe.
fn dns_commands(finding: &Finding, place: Place) -> Option<Vec<String>> {
    let settings = &place.report.settings;
    let question = |kind: &str, name: &str| Some(format!("dig +short {kind} {}", dns_name(name)?));
    let mail = || settings.mail.as_ref().map(|mail| &mail.domain);
    let line = match finding.id {
        "caa" => {
            let caa = settings.caa.as_ref()?;
            let name = match &caa.end {
                CaaEnd::Found { records } => &records.domain,
                _ => &caa.host,
            };
            question("CAA", name)
        }
        "dnssec" => question("DS", &settings.dnssec.as_ref()?.domain),
        "ipv6" => {
            let mut lines = vec![question("AAAA", &settings.ipv6.as_ref()?.host)?];
            if finding.detail_key == "detail.ipv6NoConnection" {
                let address = quoted(&place.entry.address);
                lines.push(format!("curl -sS6{HEADERS_ONLY} {address}"));
            }
            return Some(lines);
        }
        "spf" => question("TXT", mail()?),
        "dmarc" => question("TXT", &format!("_dmarc.{}", mail()?)),
        "mtasts" => {
            let domain = dns_name(&settings.mta_sts.as_ref()?.domain)?;
            let record = question("TXT", &format!("_mta-sts.{domain}"))?;
            let file = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
            return Some(vec![record, format!("curl -sSi {}", quoted(&file))]);
        }
        _ => None,
    };
    line.map(|line| vec![line])
}

/// The command that repeats the scan, with the options this check needs.
fn scan_command(problem: &Problem) -> String {
    let mut command = "secure-my-website".to_owned();
    for place in &problem.places {
        command.push(' ');
        command.push_str(&quoted(&place.entry.address));
    }
    match checks::see(problem.finding.id) {
        See::PreloadList => command.push_str(" --preload-list"),
        See::ExposedFiles if problem.finding.detail_key == "detail.exposedFilesOwn" => {
            command.push_str(" --exposed-files-from paths.txt");
        }
        See::ExposedFiles => command.push_str(" --exposed-files"),
        _ => {}
    }
    if problem.places[0].report.authentication == RequestAuthentication::Bearer {
        command.push_str(" --bearer-stdin");
    }
    command
}

/// An address as one argument of a command, the same in sh and in PowerShell. Between
/// double quotes, none of the characters kept here ends the quotes, starts an expression
/// or a second command, or means a pattern to curl. Every other byte is percent-encoded,
/// which names the same page. Square brackets stay only in the host, around an IPv6 address.
///
/// A percent sign stays only in front of two hexadecimal digits, so that the Windows
/// Command Prompt does not read `%USERNAME%` as a variable and send its value. It still
/// reads one whose name begins with such digits, and nothing written here prevents that,
/// so the report tells people on Windows to use PowerShell.
fn quoted(address: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    let bytes = address.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        // The host ends at the third slash, or before it where a query or a fragment starts.
        slashes = match byte {
            b'/' => slashes + 1,
            b'?' | b'#' => 3,
            _ => slashes,
        };
        let encodes = || {
            let digits = bytes.get(index + 1..index + 3);
            digits.is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        };
        let kept = byte.is_ascii_alphanumeric()
            || b"-._~:/?#@&'()*+,;=|".contains(&byte)
            || (byte == b'%' && encodes())
            || (slashes == 2 && b"[]".contains(&byte));
        if kept {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out.push('"');
    out
}

/// A name for a command without quotes. `None` for one that is not made of letters,
/// digits, dots, hyphens and underscores, or that a command would read as an option.
fn dns_name(name: &str) -> Option<&str> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b".-_".contains(&byte);
    (!name.is_empty() && !name.starts_with('-') && name.bytes().all(plain)).then_some(name)
}

#[cfg(test)]
mod tests;
