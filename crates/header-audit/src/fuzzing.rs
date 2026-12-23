//! What the fuzz targets in `crates/header-audit/fuzz` run.
//!
//! What a site, a name server, a file or a person says can be any bytes. Each function
//! here takes any bytes, puts them where one of those is read, and panics when the
//! program does not keep a promise in [`promises`]. The inputs are written so a person
//! can read and edit them, and none of them reaches a network.
//!
//! Compiled for fuzzing and for the tests, which run every input saved in
//! `fuzz/seeds`, and never into the programs.

mod promises;
#[cfg(test)]
mod tests;

use crate::{
    Answer as Response, AuditError, Report, accepted,
    auth::BearerToken,
    caa, certificate,
    cors_probe::{
        CorsAnswer, CorsProbe, CorsResult, CorsTest, OTHER_SITE,
        preflight::{Preflight, judge},
    },
    dns::{Answer, CaaRecord, Kind},
    dnssec,
    exposed_files::{
        ExposedFiles, FILES, FileAnswer, FileResult, MAX_READ_BYTES, MissingPage, PagePaths,
        PageProbe, PathAnswer, PathResult, recognize,
    },
    follow, import, ipv6, mail, mta_sts, old_tls,
    pages::{self, LookIn, site},
    preload_list::{self, PreloadList, PreloadListEnd},
    project, rules, scan,
    security_txt::{self, SecurityTxt},
    text::Language,
    tls,
};
use http::{HeaderMap, HeaderName, HeaderValue, Version};
use reqwest::Url;
use std::{
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

/// The name of a target and what it does with an input. Its file in `fuzz_targets` and
/// its folder in `seeds` have the same name.
pub type Target = (&'static str, fn(&[u8]));

pub const TARGETS: &[Target] = &[
    ("certificate", certificate),
    ("dns", dns),
    ("exposed_files", exposed_files),
    ("lists", lists),
    ("pages_file", pages_file),
    ("preload_list", preload_list),
    ("project", project),
    ("response", response),
    ("saved_report", saved_report),
    ("security_txt", security_txt),
    ("sitemaps", sitemaps),
    ("typed", typed),
];

/// Time a search for pages gets. It is a limit of the program, so an input can reach it.
const SEARCH: Duration = Duration::from_secs(5);

/// The first line of an input, and what follows it.
fn first_line(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|byte| *byte == b'\n') {
        Some(end) => (&data[..end], &data[end + 1..]),
        None => (data, &[]),
    }
}

/// The address in the first line, as a scan would ask it, and what follows. The word
/// `bearer` after it sends a token.
fn asked(data: &[u8]) -> Option<(Url, bool, &[u8])> {
    let (line, rest) = first_line(data);
    let line = std::str::from_utf8(line).ok()?;
    let (address, bearer) = match line.strip_suffix(" bearer") {
        Some(address) => (address, true),
        None => (line, false),
    };
    let plan = scan::ScanPlan::new(&[address], bearer).ok()?;
    Some((Url::parse(&plan.requests()[0]).ok()?, bearer, rest))
}

/// The next response: a line with the status, the header lines, an empty line and the
/// body. After a redirect the body is the next response, because nobody reads it.
fn next_response(rest: &mut &[u8]) -> Result<Response, AuditError> {
    let (status, mut after) = first_line(rest);
    let status = std::str::from_utf8(status)
        .ok()
        .and_then(|s| s.parse().ok());
    let status = status
        .filter(|status| (100..=599).contains(status))
        .ok_or(AuditError::Response)?;
    let mut headers = HeaderMap::new();
    loop {
        let (line, more) = first_line(after);
        after = more;
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            break;
        };
        let name = HeaderName::from_bytes(&line[..colon]);
        let value = HeaderValue::from_bytes(line[colon + 1..].trim_ascii());
        if let (Ok(name), Ok(value)) = (name, value) {
            headers
                .try_append(name, value)
                .map_err(|_| AuditError::Response)?;
        }
    }
    *rest = after;
    Ok(Response {
        status,
        version: Version::HTTP_11,
        headers,
        tls: None,
        chains: tls::IncompleteChains::default(),
        body: Box::new(std::io::Cursor::new(after.to_vec())),
    })
}

/// The audit of an address whose site answers with the responses in `rest`.
fn audited(address: &Url, bearer: bool, mut rest: &[u8]) -> Option<Report> {
    let authentication = if bearer {
        crate::auth::RequestAuthentication::Bearer
    } else {
        crate::auth::RequestAuthentication::None
    };
    let started = Instant::now();
    let audit = follow(address.clone(), authentication, started, &mut |_, _| {
        next_response(&mut rest)
    });
    audit.ok().map(|observed| observed.report)
}

/// The audit of an address whose site answers with an empty page.
fn plain_audit(address: &Url) -> Report {
    audited(address, false, b"200\n").expect("an empty answer is an answer")
}

/// An address, and the responses of its site: every header check, the reading of the
/// page and the redirects. The first one also answers the question whether another site
/// may send changes.
pub fn response(data: &[u8]) {
    let Some((address, bearer, rest)) = asked(data) else {
        return;
    };
    let Some(mut report) = audited(&address, bearer, rest) else {
        return;
    };
    if let Ok(first) = next_response(&mut &*rest) {
        let probe = CorsProbe {
            answers: vec![CorsAnswer {
                test: CorsTest::OtherSite,
                origin: OTHER_SITE.to_owned(),
                status: Some(200),
                result: CorsResult::NotAllowed {},
            }],
            preflight: Some(Preflight {
                status: Some(200),
                result: judge(&first.headers),
            }),
        };
        rules::cors::apply_probe(&mut report.findings, &probe);
        report.settings.cors_probe = Some(probe);
    }
    promises::every_report_opens_again(&address, report);
}

/// An address, and the records of its name servers: lines such as
/// `example.com TXT v=spf1 -all`, `example.com CAA 0 issue ca.example`,
/// `example.com MX mail.example.com` and `example.com AAAA 2606:4700::1`. DS and DNSKEY
/// hold their bytes as hexadecimal digits. A line with a name and `?` is a name no server
/// answers for, and the lines `example.com FILE mode: enforce` are its MTA-STS policy.
pub fn dns(data: &[u8]) {
    let Some((address, _, rest)) = asked(data) else {
        return;
    };
    let lines: Vec<_> = rest.split(|byte| *byte == b'\n').collect();
    let texts = |name: &String| records(&lines, name, b" TXT ", |text| Some(text.to_vec()));
    let found = mail::look_up(&address, &mut |names| names.iter().map(texts).collect());
    let mut report = plain_audit(&address);
    rules::mail::apply(&mut report.findings, &found);
    report.settings.mail = Some(found);
    let mut bytes = |questions: &[(Kind, String)]| {
        let one = |(kind, name): &(Kind, String)| match kind {
            Kind::Txt => texts(name),
            Kind::Mx => records(&lines, name, b" MX ", |server| Some(server.to_vec())),
            Kind::Ds => records(&lines, name, b" DS ", hexadecimal),
            Kind::Dnskey => records(&lines, name, b" DNSKEY ", hexadecimal),
        };
        questions.iter().map(one).collect()
    };
    let keys = dnssec::look_up(&address, &mut bytes);
    rules::dnssec::apply(&mut report.findings, &keys);
    report.settings.dnssec = Some(keys);
    let policy = mta_sts::look_up(&address, &mut bytes, &mut |domain| {
        let name = domain.to_owned();
        match records(&lines, &name, b" FILE ", |line| Some(line.to_vec())) {
            Answer::Records(lines) => Ok(lines.join(&b'\n')),
            _ => Err(mta_sts::FileProblem::Status { status: 404 }),
        }
    });
    rules::mta_sts::apply(&mut report.findings, &policy);
    report.settings.mta_sts = Some(policy);
    let over_ipv6 = ipv6::look_up(
        &address,
        |name| records(&lines, name, b" AAAA ", ipv6_address),
        |_| ipv6::Connection::Accepted,
    );
    rules::ipv6::apply(&mut report.findings, &over_ipv6);
    report.settings.ipv6 = Some(over_ipv6);
    // As in a scan, only a site over https is asked who may issue its certificate.
    if address.scheme() == "https" {
        let issuers = caa::look_up(&address, |names| {
            let one = |name: &String| records(&lines, name, b" CAA ", caa_record);
            names.iter().map(one).collect()
        });
        rules::caa::apply(&mut report.findings, &issuers, None);
        report.settings.caa = Some(issuers);
    }
    promises::every_report_opens_again(&address, report);
}

fn records<T>(
    lines: &[&[u8]],
    name: &str,
    kind: &[u8],
    read: impl Fn(&[u8]) -> Option<T>,
) -> Answer<T> {
    let of_name = |line: &&[u8]| line.strip_prefix(name.as_bytes()).map(<[u8]>::to_vec);
    let of_name: Vec<_> = lines.iter().filter_map(of_name).collect();
    if of_name.iter().any(|line| line == b" ?") {
        return Answer::Unknown;
    }
    let found: Vec<_> = of_name
        .iter()
        .filter_map(|line| read(line.strip_prefix(kind)?))
        .collect();
    if found.is_empty() {
        Answer::Empty
    } else {
        Answer::Records(found)
    }
}

fn ipv6_address(text: &[u8]) -> Option<std::net::Ipv6Addr> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

fn hexadecimal(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    text.chunks(2)
        .map(|pair| match pair {
            [high, low] => u8::try_from(digit(*high)? << 4 | digit(*low)?).ok(),
            _ => None,
        })
        .collect()
}

/// `0 issue ca.example`, as a zone file writes it without the quotes. The first bit of
/// the number marks a record as critical.
fn caa_record(line: &[u8]) -> Option<CaaRecord> {
    let mut parts = line.splitn(3, |byte| *byte == b' ');
    let flags: u8 = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
    Some(CaaRecord {
        critical: flags & 0x80 != 0,
        tag: String::from_utf8_lossy(parts.next()?).into_owned(),
        value: parts.next().unwrap_or_default().to_vec(),
    })
}

/// A Content-Type, and a body the site gives for every file it is asked for.
pub fn exposed_files(data: &[u8]) {
    let (kind, body) = first_line(data);
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(kind) {
        headers.insert("content-type", value);
    }
    let complete = body.len() <= MAX_READ_BYTES;
    let body = &body[..body.len().min(MAX_READ_BYTES)];
    let files = FILES.iter().map(|file| FileAnswer {
        path: file.path.to_owned(),
        status: Some(200),
        result: if file.kind.matches(body, complete, &headers) {
            FileResult::Found {}
        } else {
            FileResult::NotFound {}
        },
    });
    let page_path = |probe: PageProbe, path: &str| PagePaths::Asked {
        paths: vec![PathAnswer {
            path: path.to_owned(),
            status: Some(200),
            result: if probe.found(body, &headers) {
                PathResult::Found {}
            } else {
                PathResult::NotFound {}
            },
        }],
        more: false,
    };
    let found = ExposedFiles {
        origin: "https://shop.example".to_owned(),
        missing_page: MissingPage {
            status: Some(404),
            result: recognize(body),
        },
        answers: files.collect(),
        own_paths: None,
        folder: None,
        listings: page_path(PageProbe::Listing, "/assets/"),
        source_maps: page_path(PageProbe::SourceMap, "/assets/app.js.map"),
    };
    let address = Url::parse("https://shop.example/").expect("an address");
    let mut report = plain_audit(&address);
    rules::exposed_files::apply(&mut report.findings, &found);
    report.settings.exposed_files = Some(found);
    promises::every_report_opens_again(&address, report);
}

/// An address, and the security.txt found there. A scan asks for one only over https.
pub fn security_txt(data: &[u8]) {
    let asked = asked(data).filter(|(address, ..)| address.scheme() == "https");
    let Some((address, _, body)) = asked else {
        return;
    };
    let mut file = address.clone();
    file.set_path("/.well-known/security.txt");
    file.set_query(None);
    let found = SecurityTxt {
        address: file.as_str().to_owned(),
        status: Some(200),
        end: security_txt::read_file(body, &file),
    };
    let mut report = plain_audit(&address);
    rules::securitytxt::apply(&mut report.findings, &found);
    report.settings.security_txt = Some(found);
    promises::every_report_opens_again(&address, report);
}

/// An address, and what hstspreload.org says about its host.
pub fn preload_list(data: &[u8]) {
    let Some((address, _, body)) = asked(data) else {
        return;
    };
    let host = crate::domain_name::host(&address);
    let end = if crate::domain_name::is_public(&address) {
        let unread = PreloadListEnd::Failed {
            key: AuditError::Response.key().to_owned(),
        };
        preload_list::read_answer(body, &host).unwrap_or(unread)
    } else {
        PreloadListEnd::NotPublic {}
    };
    let found = PreloadList { host, end };
    let mut report = plain_audit(&address);
    rules::preload_list::apply(&mut report.findings, &found);
    report.settings.preload_list = Some(found);
    promises::every_report_opens_again(&address, report);
}

/// The certificate of a site, as DER, and the same bytes as the reply of its server to an
/// offer of old TLS.
pub fn certificate(data: &[u8]) {
    let address = Url::parse("https://shop.example/").expect("an address");
    let mut report = plain_audit(&address);
    let old = old_tls::look_up(|_| old_tls::read_reply(data));
    rules::old_tls::apply(&mut report.findings, old);
    report.settings.old_tls = Some(old);
    if let Some(summary) = certificate::summarize(data) {
        report.settings.certificate = Some(summary);
    }
    promises::every_report_opens_again(&address, report);
}

/// An address, and the documents of its site in the order they are asked for. Each one
/// starts with a line such as `%% 200`, or `%% 301 /map.xml` for a redirect. The site is
/// searched for its sitemaps, and then for the links of the page as well.
pub fn sitemaps(data: &[u8]) {
    let Some((address, _, rest)) = asked(data) else {
        return;
    };
    for look_in in [LookIn::Sitemaps, LookIn::LinksAndSitemaps] {
        let mut documents = Documents { rest };
        let deadline = Instant::now() + SEARCH;
        let stop = AtomicBool::new(false);
        match site::search(&address, look_in, &mut documents, deadline, &stop) {
            Ok(found) => {
                let on_site = |page: &Url| crate::redirect_allowed(&address, page);
                promises::found_pages_can_be_scanned(&found, on_site);
            }
            Err(error) => promises::people_can_read(&error.message()),
        }
    }
}

struct Documents<'a> {
    rest: &'a [u8],
}

impl site::Fetch for Documents<'_> {
    fn get(
        &mut self,
        url: &Url,
        _wanted: site::Wanted,
        _timeout: Duration,
    ) -> Result<site::Response, AuditError> {
        let (head, after) = first_line(self.rest);
        let next = after.windows(4).position(|bytes| bytes == b"\n%% ");
        let (body, rest) = match next {
            Some(end) => (&after[..end], &after[end + 1..]),
            None => (after, &[][..]),
        };
        self.rest = rest;
        let head = std::str::from_utf8(head).map_err(|_| AuditError::Response)?;
        let head = head.strip_prefix("%% ").ok_or(AuditError::Connection)?;
        let (status, location) = head.split_once(' ').unwrap_or((head, ""));
        let status = status.parse().map_err(|_| AuditError::Response)?;
        let mut headers = HeaderMap::new();
        if !location.is_empty() {
            let location = location.parse().map_err(|_| AuditError::Response)?;
            headers.insert("location", location);
        }
        let location = match status {
            301 | 302 | 303 | 307 | 308 => crate::redirect_destination(url, &headers)?,
            _ => None,
        };
        Ok(site::Response {
            status,
            location,
            encoded: false,
            body: Box::new(std::io::Cursor::new(body.to_vec())),
        })
    }
}

/// The ending of a file name, and the file with pages: a sitemap, a table or a list.
pub fn pages_file(data: &[u8]) {
    let (extension, file) = first_line(data);
    let extension = std::str::from_utf8(extension).ok();
    match pages::parse_pages_file(file, extension) {
        Ok(found) => promises::found_pages_can_be_scanned(&found, |_| true),
        Err(error) => promises::people_can_read(&error.message()),
    }
}

/// A saved report, which somebody may have changed.
pub fn saved_report(data: &[u8]) {
    if let Ok(scan) = import::parse_scan(data) {
        promises::a_scan_opens_again(&scan);
        promises::nothing_changed_between(&scan, &scan);
    }
}

/// A scan project.
pub fn project(data: &[u8]) {
    match project::parse_project(data) {
        Ok(found) => promises::a_project_opens_again(&found),
        Err(error) => {
            for language in [Language::En, Language::Pl] {
                promises::people_can_read(&error.message(language));
            }
        }
    }
}

/// A list of addresses, or of paths to look for: both are one entry a line.
pub fn lists(data: &[u8]) {
    if let Ok(lines) = scan::parse_address_list(data) {
        let lines: Vec<_> = lines.into_iter().map(|line| line.address).collect();
        for bearer in [false, true] {
            if let Ok(plan) = scan::ScanPlan::new(&lines, bearer) {
                promises::a_plan_asks_what_it_says(&plan);
            }
        }
    }
    match crate::exposed_files::own::parse_own_paths(data) {
        Ok(paths) => promises::own_paths_stay_on_the_site(&paths),
        Err(error) => promises::people_can_read(&error.message(Language::En)),
    }
}

/// What a person types or pipes in: an address, a day, a token.
pub fn typed(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(address) = crate::parse_target(text) {
            promises::an_address_is_safe_to_ask(&address);
        }
        if let Some(day) = accepted::parse_date(text) {
            assert_eq!(accepted::date_text(day), text);
        }
    }
    if let Ok(token) = BearerToken::read_from(&mut &data[..]) {
        promises::a_token_is_one_word_nobody_sees(&token);
    }
}
