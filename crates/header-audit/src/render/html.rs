//! The report as one HTML page to open, print or attach to a ticket.
//!
//! The page carries its whole stylesheet and no script, font, image or link to
//! anything outside it, and its own Content-Security-Policy forbids loading any,
//! so opening it never contacts a third party. Every text, from the program or
//! from the response, is escaped; nothing from the response reaches an attribute.
//! The colours, sizes and status marks are the window's (resources/), so a saved
//! report looks like the result it came from.

use super::{Tone, evidence, evidence_note, notices, response_facts, status_class, status_counts};
use crate::{Report, Status, text::Language};
use std::fmt::Write as _;

const PALETTE: &str = include_str!("../../../../resources/palette.css");
const TOKENS: &str = include_str!("../../../../resources/tokens.css");
const STATUS: &str = include_str!("../../../../resources/status.css");
const LAYOUT: &str = include_str!("../../../../resources/report.css");
const BRAND: &str = include_str!("../../../../resources/brand-mark.json");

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
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Brand {
        view_box: String,
        shackle: String,
        body: String,
        bean: String,
    }
    let brand: Brand = serde_json::from_str(BRAND).expect("bundled brand mark must be valid");
    let _ = write!(
        out,
        "<svg viewBox=\"{}\" aria-hidden=\"true\"><path class=\"brand__shackle\" d=\"{}\"/><path class=\"brand__body\" d=\"{}\"/><path class=\"brand__bean\" d=\"{}\"/></svg>",
        brand.view_box, brand.shackle, brand.body, brand.bean
    );
}

fn status_label(out: &mut String, status: Status, language: Language) {
    let _ = write!(out, "<span class=\"result {}\">", status_class(status));
    glyph(out, status);
    text(out, language.text(status.key()));
    out.push_str("</span>");
}

fn anchor(id: &str) -> String {
    // Check ids are fixed identifiers of the audit, never response data.
    format!("check-{id}")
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

pub(crate) fn render(report: &Report, language: Language) -> Page {
    let t = |key| language.text(key);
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
    text(&mut out, &report.origin);
    out.push_str("</title>\n<style>\n");
    for sheet in [PALETTE, TOKENS, STATUS, LAYOUT] {
        out.push_str(sheet);
        out.push('\n');
    }
    out.push_str("</style>\n</head>\n<body>\n<main class=\"report\">\n");

    // Which response the checks describe.
    out.push_str("<header class=\"card\">\n<p class=\"product\">");
    brand(&mut out);
    text(&mut out, t("app.name"));
    out.push_str(" · ");
    text(&mut out, t("report.title"));
    out.push_str("</p>\n<h1 class=\"origin\">");
    text(&mut out, &report.origin);
    out.push_str("</h1>\n<p class=\"lead\">");
    text(&mut out, t("report.lead"));
    out.push_str("</p>\n<dl class=\"facts\">\n");
    for fact in response_facts(report, language) {
        out.push_str("<div><dt>");
        text(&mut out, fact.label);
        out.push_str(if fact.data {
            "</dt><dd class=\"data\">"
        } else {
            "</dt><dd>"
        });
        text(&mut out, &fact.value);
        out.push_str("</dd></div>\n");
    }
    out.push_str("</dl>\n");
    for notice in notices(report, language) {
        out.push_str(match notice.tone {
            Tone::Neutral => "<div class=\"notice\">",
            Tone::Caution => "<div class=\"notice notice--caution\">",
        });
        if let Some(title) = notice.title {
            out.push_str("<strong>");
            text(&mut out, title);
            out.push_str("</strong>");
        }
        out.push_str("<p>");
        text(&mut out, notice.text);
        out.push_str("</p></div>\n");
    }
    out.push_str("</header>\n");

    // The answer to "is anything wrong here", then a table of contents.
    let ordered = super::by_priority(&report.findings);
    out.push_str("<section class=\"card\" aria-labelledby=\"checks\">\n<h2 id=\"checks\">");
    text(&mut out, t("checks.title"));
    out.push_str("</h2>\n<ul class=\"counters\">\n");
    for (status, count) in status_counts(&report.findings) {
        let _ = write!(out, "<li class=\"{}\"><strong>", status_class(status));
        glyph(&mut out, status);
        let _ = write!(out, "{count}</strong><span>");
        text(&mut out, t(status.key()));
        out.push_str("</span></li>\n");
    }
    out.push_str("</ul>\n<div class=\"bar\" aria-hidden=\"true\">");
    for finding in &ordered {
        let _ = write!(
            out,
            "<span class=\"{}\"></span>",
            status_class(finding.status)
        );
    }
    out.push_str("</div>\n<table class=\"overview\">\n<thead><tr><th scope=\"col\">");
    text(&mut out, t("report.check"));
    out.push_str("</th><th scope=\"col\">");
    text(&mut out, t("report.result"));
    out.push_str("</th></tr></thead>\n<tbody>\n");
    for finding in &ordered {
        let _ = write!(out, "<tr><td><a href=\"#{}\">", anchor(finding.id));
        text(&mut out, t(finding.title_key));
        out.push_str("</a></td><td>");
        status_label(&mut out, finding.status, language);
        out.push_str("</td></tr>\n");
    }
    out.push_str("</tbody>\n</table>\n</section>\n");

    // Each check: what was seen, what it means and the next step.
    for finding in &ordered {
        let _ = write!(
            out,
            "<section class=\"card check {}\" id=\"{}\">\n<div class=\"check__head\"><h2>",
            status_class(finding.status),
            anchor(finding.id)
        );
        glyph(&mut out, finding.status);
        text(&mut out, t(finding.title_key));
        out.push_str("</h2>");
        status_label(&mut out, finding.status, language);
        out.push_str("</div>\n<div class=\"check__grid\">\n");
        // Cookies get a table across the card. Their grid holds only the totals.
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
        if !rows.is_empty() || note.is_some() {
            out.push_str("<div><h3>");
            text(&mut out, t("finding.seen"));
            out.push_str("</h3>");
            if !rows.is_empty() {
                out.push_str("<dl class=\"evidence\">\n");
                for (label, value) in &rows {
                    out.push_str("<div><dt>");
                    text(&mut out, label);
                    out.push_str("</dt><dd>");
                    text(&mut out, value);
                    out.push_str("</dd></div>\n");
                }
                out.push_str("</dl>");
            }
            if let Some(note) = note {
                out.push_str("<p class=\"note\">");
                text(&mut out, t(note));
                out.push_str("</p>");
            }
            out.push_str("</div>\n");
        }
        out.push_str("<div><h3>");
        text(&mut out, t("finding.meaning"));
        out.push_str("</h3><p>");
        text(&mut out, t(finding.detail_key));
        out.push_str("</p></div>\n<div class=\"next\"><h3>");
        text(&mut out, t("finding.nextStep"));
        out.push_str("</h3><p>");
        text(&mut out, t(finding.guidance_key));
        out.push_str("</p></div>\n</div>\n");
        if let Some(cookies) = cookies {
            cookie_table(&mut out, cookies, language);
        }
        out.push_str("</section>\n");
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
        report.schema_version
    );
    Page { body: out, end }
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
