//! A scan run: several addresses checked one after another with the same request
//! settings. Every listed address gets one entry, in list order, with either its
//! report or the reason it has none, so a partial result never looks complete.

use crate::{
    InspectionFailure, Report, Status,
    auth::{BearerToken, RequestAuthentication},
    files::{self, ReadError},
    protocol::{self, Http3Probe},
};
use reqwest::Url;
use serde::Serialize;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

/// Addresses in one scan. Each can take the whole audit deadline and the HTTP/3
/// check, so the limit also bounds how long a scan can run.
pub const MAX_SCAN_ADDRESSES: usize = 20;
/// Size of an address list file. Large enough for a saved list of found pages, most of
/// it commented out, which is read back as it is.
pub const MAX_ADDRESS_LIST_BYTES: usize = 8 * 1024 * 1024;
/// The version of the saved scan format.
pub const SCHEMA_VERSION: u8 = 3;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRun {
    pub schema_version: u8,
    /// How every request of the scan was sent.
    pub authentication: RequestAuthentication,
    /// One entry per listed address, in list order.
    pub entries: Vec<ScanEntry>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanEntry {
    /// The requested address without its query or fragment, which often carry secrets.
    pub address: String,
    #[serde(flatten)]
    pub outcome: ScanOutcome,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ScanOutcome {
    Report(Box<Report>),
    /// The address has no report, and this is why.
    Failure(InspectionFailure),
}

impl ScanEntry {
    pub fn report(&self) -> Option<&Report> {
        match &self.outcome {
            ScanOutcome::Report(report) => Some(report),
            ScanOutcome::Failure(_) => None,
        }
    }

    pub fn failure(&self) -> Option<&InspectionFailure> {
        match &self.outcome {
            ScanOutcome::Report(_) => None,
            ScanOutcome::Failure(failure) => Some(failure),
        }
    }

    /// The origin of the final response when it is not the address's own, after an
    /// upgrade from HTTP to HTTPS.
    pub fn final_origin(&self) -> Option<&str> {
        let report = self.report()?;
        let address = Url::parse(&self.address).ok()?;
        (address.origin().ascii_serialization() != report.origin).then_some(&report.origin)
    }
}

impl ScanRun {
    /// A scan of one address that produced a report.
    pub fn single(address: String, report: Report) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            authentication: report.authentication,
            entries: vec![ScanEntry {
                address,
                outcome: ScanOutcome::Report(Box::new(report)),
            }],
        }
    }

    pub fn reports(&self) -> impl Iterator<Item = &Report> {
        self.entries.iter().filter_map(ScanEntry::report)
    }

    /// Addresses without a report. Any of them makes the scan incomplete.
    pub fn failures(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.failure().is_some())
            .count()
    }

    /// Warning findings across all reports of the scan.
    pub fn warnings(&self) -> usize {
        self.reports()
            .flat_map(|report| &report.findings)
            .filter(|finding| finding.status == Status::Warning)
            .count()
    }
}

/// Why a scan has no result to show: the list was rejected before any request, or
/// its only address failed. `index` names the address at fault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFailure {
    pub key: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_origin_probe: Option<Http3Probe>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
}

impl From<&'static str> for ScanFailure {
    fn from(key: &'static str) -> Self {
        Self {
            key,
            initial_origin_probe: None,
            index: None,
        }
    }
}

impl From<PlanError> for ScanFailure {
    fn from(error: PlanError) -> Self {
        Self {
            key: error.key,
            initial_origin_probe: None,
            index: error.index,
        }
    }
}

impl From<&InspectionFailure> for ScanFailure {
    fn from(failure: &InspectionFailure) -> Self {
        Self {
            key: failure.key,
            initial_origin_probe: failure.initial_origin_probe,
            index: None,
        }
    }
}

/// The address a scan is checking, and what it is waiting for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    /// One-based.
    pub position: usize,
    pub total: usize,
    pub address: String,
    pub step: Step,
}

/// What an address is waiting for, so a scan that takes minutes shows it is
/// working and on what.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind"
)]
pub enum Step {
    /// The address itself, with its redirects.
    Page,
    /// HTTP/3 of the origin.
    Http3,
    /// http://, security.txt and CAA records of the host.
    Host,
    /// The DNS of the domain: its mail records, its mail encryption policy and its keys.
    Domain,
    /// The host over IPv6.
    Ipv6,
    /// The host asked about at the keeper of the HSTS preload list.
    PreloadList,
    /// The address asked as other sites would ask it.
    Cors,
    /// Files that should not be public at `place`, the origin or one of its
    /// folders: the requests sent so far and the most it sends.
    ExposedFiles {
        place: String,
        sent: usize,
        total: usize,
    },
    /// The folders the page loads files from, asked whether they list their files.
    Listings { sent: usize, total: usize },
    /// The source maps of the scripts the page loads, asked whether they can be
    /// downloaded.
    SourceMaps { sent: usize, total: usize },
}

impl ScanPlan {
    /// What [`run`] reports for the address at `index`.
    pub(crate) fn progress(&self, index: usize, step: Step) -> Progress {
        Progress {
            position: index + 1,
            total: self.addresses.len(),
            address: self.addresses[index].clone(),
            step,
        }
    }
}

impl ScanRun {
    /// The reason a scan of one address has no report. A scan of several addresses
    /// always has a result, with the reason kept in each failed entry.
    pub fn only_failure(&self) -> Option<&InspectionFailure> {
        match self.entries.as_slice() {
            [entry] => entry.failure(),
            _ => None,
        }
    }
}

/// Why a list of addresses cannot be scanned. Nothing has been sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanError {
    pub key: &'static str,
    /// The zero-based position of the address the error is about.
    pub index: Option<usize>,
    /// For a repeated address, the zero-based position of its first occurrence.
    pub first: Option<usize>,
}

impl PlanError {
    const fn list(key: &'static str) -> Self {
        Self {
            key,
            index: None,
            first: None,
        }
    }

    pub(crate) const fn at(key: &'static str, index: usize) -> Self {
        Self {
            key,
            index: Some(index),
            first: None,
        }
    }
}

/// A checked list of addresses. Every address is valid and unique, and with a token
/// every address uses HTTPS on one origin, so a mistyped host cannot receive it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanPlan {
    /// The canonical URL each request goes to, query included.
    requests: Vec<String>,
    addresses: Vec<String>,
    authentication: RequestAuthentication,
}

impl ScanPlan {
    pub fn new(inputs: &[impl AsRef<str>], bearer: bool) -> Result<Self, PlanError> {
        if inputs.is_empty() {
            return Err(PlanError::list("error.addressListEmpty"));
        }
        if inputs.len() > MAX_SCAN_ADDRESSES {
            return Err(PlanError::list("error.addressListLimit"));
        }
        let mut requests = Vec::with_capacity(inputs.len());
        let mut addresses: Vec<String> = Vec::with_capacity(inputs.len());
        let mut token_origin = None;
        for (index, input) in inputs.iter().enumerate() {
            let url = crate::parse_target(input.as_ref())
                .map_err(|error| PlanError::at(error.key(), index))?;
            // The canonical form can be longer than what was typed, for example after
            // punycode or percent-encoding. It is what is requested, saved and read back.
            if url.as_str().len() > crate::MAX_TARGET_BYTES {
                return Err(PlanError::at(crate::AuditError::InvalidUrl.key(), index));
            }
            if bearer {
                if url.scheme() != "https" {
                    return Err(PlanError::at("error.bearerHttps", index));
                }
                let origin = url.origin();
                if *token_origin.get_or_insert_with(|| origin.clone()) != origin {
                    return Err(PlanError::at("error.bearerOneOrigin", index));
                }
            }
            let address = address(&url);
            if let Some(first) = addresses.iter().position(|seen| *seen == address) {
                return Err(PlanError {
                    key: "error.addressRepeated",
                    index: Some(index),
                    first: Some(first),
                });
            }
            addresses.push(address);
            requests.push(url.into());
        }
        Ok(Self {
            requests,
            addresses,
            authentication: if bearer {
                RequestAuthentication::Bearer
            } else {
                RequestAuthentication::None
            },
        })
    }

    /// The addresses as the report will name them, in list order.
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    /// The canonical URLs the scan requests, in list order. Unlike [`Self::addresses`]
    /// they keep the query, so a saved project repeats the same requests.
    pub fn requests(&self) -> &[String] {
        &self.requests
    }

    pub const fn authentication(&self) -> RequestAuthentication {
        self.authentication
    }
}

/// The saved name of a requested URL: everything but the query and fragment.
pub fn address(url: &Url) -> String {
    let mut address = url.clone();
    address.set_query(None);
    address.set_fragment(None);
    address.into()
}

/// Checks the planned addresses in order. `progress` is called before the first
/// request of each address, at the start of each step and after each request for
/// exposed files. Once `stop` is set, the remaining addresses are recorded as
/// stopped instead of being requested. A mistake of the program that ends the audit of
/// one address is recorded as its failure, and the others keep their results.
pub fn run(
    plan: &ScanPlan,
    token: Option<&BearerToken>,
    options: ScanOptions,
    stop: &AtomicBool,
    progress: impl FnMut(Progress),
) -> ScanRun {
    run_with(
        plan,
        token,
        options.probe_http3.then_some(protocol::probe_origin),
        options.preload_list.then_some(crate::preload_list::probe),
        options.exposed_files.map(|own| {
            crate::exposed_files::Lists::new(
                crate::exposed_files::ask_list,
                crate::exposed_files::ask_page_paths,
                own,
            )
        }),
        stop,
        progress,
    )
}

/// The requests a scan sends only when asked. Each has a switch of its own, so
/// a new one never starts in a scan that was set up before it existed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanOptions {
    /// Checks HTTP/3 on each origin.
    pub probe_http3: bool,
    /// Asks hstspreload.org about each host, which gets the name of the host.
    pub preload_list: bool,
    /// When set, asks each origin, and the first folder of each address, for files
    /// that should never be public, each origin for the paths the user added, the
    /// folders each page loads files from whether they list their files, and the
    /// source maps of the scripts of each page.
    pub exposed_files: Option<crate::exposed_files::OwnPaths>,
}

/// [`run`] with the HTTP/3 check, the question about the preload list and the requests
/// for exposed files supplied by the caller.
pub(crate) fn run_with(
    plan: &ScanPlan,
    token: Option<&BearerToken>,
    mut check: Option<impl FnMut(&str) -> Http3Probe>,
    ask_list: Option<impl FnMut(&reqwest::Url) -> crate::preload_list::PreloadList>,
    mut files_lists: Option<
        crate::exposed_files::Lists<
            impl FnMut(&str, &[String], &mut dyn FnMut()) -> crate::exposed_files::List,
            impl FnMut(
                crate::exposed_files::PageProbe,
                &str,
                &[String],
                &mut dyn FnMut(),
            ) -> Vec<crate::exposed_files::PathAnswer>,
        >,
    >,
    stop: &AtomicBool,
    mut progress: impl FnMut(Progress),
) -> ScanRun {
    let probe_http3 = check.is_some();
    // One HTTP/3 check per origin. A later address of the same origin reuses the result.
    let mut probes: Vec<(String, Http3Probe)> = Vec::new();
    let mut probe = |origin: &str| {
        if let Some((_, result)) = probes.iter().find(|(seen, _)| seen == origin) {
            return *result;
        }
        let result = check
            .as_mut()
            .map_or(Http3Probe::NotTested, |check| check(origin));
        probes.push((origin.to_owned(), result));
        result
    };
    // One check of http://<host>/, of security.txt and of CAA per host. A later address
    // of the same host reuses them.
    let mut entry_check = once_for_each(
        |origin| origin.host_str().unwrap_or_default().to_owned(),
        crate::host_checks,
    );
    // One set of questions per domain, one question about IPv6 per host and port, and one
    // about the preload list per host. Later addresses reuse the answers.
    let mut domain_check = once_for_each(crate::domain_name::domain_of, crate::domain_checks);
    let mut ipv6_check = once_for_each(crate::ipv6::asked_about, crate::ipv6::probe);
    let mut list_check = ask_list.map(|ask| once_for_each(crate::domain_name::host, ask));
    // One request per file, origin and folder. A later address of the same origin
    // or folder reuses the answers.
    let mut files_probe = files_lists.as_mut().map(|lists| {
        move |target: &reqwest::Url,
              page: &crate::exposed_files::PageFiles,
              step: &mut dyn FnMut(Step)| lists.for_address(target, page, step)
    });
    // The plan checked the addresses for this mode. Never send a token it did not check.
    let mismatch = token.is_some() != (plan.authentication == RequestAuthentication::Bearer);
    let mut entries = Vec::with_capacity(plan.requests.len());
    for (index, (request, address)) in plan.requests.iter().zip(&plan.addresses).enumerate() {
        let outcome = if mismatch {
            ScanOutcome::Failure(InspectionFailure::from("error.tokenInput"))
        } else if stop.load(Ordering::Acquire) {
            ScanOutcome::Failure(InspectionFailure::from("error.scanStopped"))
        } else {
            let mut step = |step: Step| progress(plan.progress(index, step));
            step(Step::Page);
            let probe: Option<&mut dyn FnMut(&str) -> Http3Probe> =
                if probe_http3 { Some(&mut probe) } else { None };
            // Asked for every address: two pages of one site can answer differently.
            let mut cors = crate::cors_probe::probe;
            let audit = || {
                crate::inspect_with(
                    request,
                    token,
                    crate::Probes {
                        http3: probe,
                        host: Some(&mut entry_check),
                        domain: Some(&mut domain_check),
                        ipv6: Some(&mut ipv6_check),
                        preload_list: list_check
                            .as_mut()
                            .map(|check| check as &mut dyn FnMut(&reqwest::Url) -> _),
                        cors: Some(&mut cors),
                        exposed_files: files_probe
                            .as_mut()
                            .map(|probe| probe as &mut crate::ExposedFilesProbe<'_>),
                        step: &mut step,
                    },
                )
            };
            // What the memories of the checks hold is complete at any moment.
            match catch_unwind(AssertUnwindSafe(audit)) {
                Ok(Ok(report)) => ScanOutcome::Report(Box::new(report)),
                Ok(Err(failure)) => ScanOutcome::Failure(failure),
                Err(_) => ScanOutcome::Failure(InspectionFailure::from("error.addressBroke")),
            }
        };
        entries.push(ScanEntry {
            address: address.clone(),
            outcome,
        });
    }
    ScanRun {
        schema_version: SCHEMA_VERSION,
        authentication: plan.authentication,
        entries,
    }
}

/// A check that runs once for each name `name_of` gives, and answers again from memory.
fn once_for_each<T: Clone>(
    name_of: impl Fn(&reqwest::Url) -> String,
    mut check: impl FnMut(&reqwest::Url) -> T,
) -> impl FnMut(&reqwest::Url) -> T {
    let mut known: Vec<(String, T)> = Vec::new();
    move |origin| {
        let name = name_of(origin);
        if let Some((_, result)) = known.iter().find(|(seen, _)| *seen == name) {
            return result.clone();
        }
        let result = check(origin);
        known.push((name, result.clone()));
        result
    }
}

/// An address read from a list file, with the line it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedAddress {
    /// One-based line number in the file.
    pub line: usize,
    pub address: String,
}

/// Reads one address per line. Blank lines and lines starting with `#` are skipped,
/// surrounding spaces are ignored, and a UTF-8 BOM is accepted. The file is not
/// checked against the scan limits here, so the caller can name the line at fault.
pub fn read_address_list(path: &Path) -> Result<Vec<ListedAddress>, &'static str> {
    let mut bytes = Vec::new();
    files::read_limited(path, MAX_ADDRESS_LIST_BYTES, &mut bytes).map_err(|error| match error {
        ReadError::Read => "error.addressListRead",
        ReadError::TooLarge => "error.addressListSize",
    })?;
    parse_address_list(&bytes)
}

pub fn parse_address_list(bytes: &[u8]) -> Result<Vec<ListedAddress>, &'static str> {
    if bytes.len() > MAX_ADDRESS_LIST_BYTES {
        return Err("error.addressListSize");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "error.addressListText")?;
    Ok(files::list_lines(text)
        .map(|(line, address)| ListedAddress {
            line,
            address: address.to_owned(),
        })
        .collect())
}

#[cfg(test)]
mod tests;
