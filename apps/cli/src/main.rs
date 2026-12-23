mod color;
mod dry_run;
mod options;

use color::color_output;
use header_audit::{
    InspectionFailure, Status,
    accepted::{self, AcceptedWarnings, Judge},
    auth::{BearerToken, RequestAuthentication},
    export::{render_scan, save_scan, save_scan_with_token},
    exposed_files::{self, OwnPaths},
    pages::{self, FoundPages, LookIn},
    project::{self, SaveMode, ScanProject},
    render::{
        bug_report,
        terminal::{ComparisonSides, Style, write_accepted_summary, write_comparison, write_scan},
    },
    scan::{self, ListedAddress, PlanError, Progress, ScanOptions, ScanPlan, ScanRun, Step},
    text::{Language, english as t},
};
use options::Options;
use std::{
    ffi::OsString,
    io::{self, BufWriter, IsTerminal, StdoutLock, Write},
    ops::ControlFlow::{self, Break, Continue},
    path::Path,
    process::ExitCode,
    sync::atomic::AtomicBool,
};

/// Exit code of a scan in which at least one address has no report.
const INCOMPLETE: u8 = 3;
/// How much of a long text is gathered before it goes to stdout.
const OUTPUT_BUFFER_BYTES: usize = 64 * 1024;

/// What a step hands to the next one, or the exit code of a run that ends with it.
type Next<T> = Result<ControlFlow<u8, T>, &'static str>;

/// The scan the options, a project or found pages describe.
struct Job {
    plan: ScanPlan,
    probe_http3: bool,
    accepted: AcceptedWarnings,
}

fn run() -> Result<u8, &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let Some(text) = about(&args) {
        writeln!(io::stdout().lock(), "{text}").map_err(|_| "error.output")?;
        return Ok(0);
    }
    let options = options::parse(&args)?;
    if let Some(path) = &options.report_path {
        return show_saved(path, &options);
    }
    let found = match find_pages(&options)? {
        Continue(found) => found,
        Break(code) => return Ok(code),
    };
    let job = match prepare(&options, found.as_ref())? {
        Continue(job) => job,
        Break(code) => return Ok(code),
    };
    if let Some(path) = &options.save_project_path {
        return save_project(job, path);
    }
    // Read before the token and the network, so a wrong path costs no request.
    let own_paths = match &options.own_paths_path {
        Some(path) => match exposed_files::read_own_paths(path) {
            Ok(paths) => paths,
            Err(error) => return report_problem(&error.message(Language::En)),
        },
        None => OwnPaths::default(),
    };
    // Read before the token and the network, so a missing or invalid baseline costs nothing.
    let baseline = options
        .baseline_path
        .as_ref()
        .map(|path| header_audit::import::load_scan(path).map_err(|e| e.key()))
        .transpose()?;
    // One day for the whole run, so a scan that passes midnight judges every warning alike.
    let judge = job.accepted.on(accepted::today());
    if options.dry_run {
        dry_run::explain(&options, &job, &own_paths, judge)?;
        return Ok(0);
    }
    let token = options.bearer_stdin.then(read_token).transpose()?;
    if let Some(found) = &found {
        let count = found.suggested.len().to_string();
        note(&t("cli.pagesChecking").replace("{count}", &count))?;
    }
    let scan = scan::run(
        &job.plan,
        token.as_ref(),
        ScanOptions {
            probe_http3: job.probe_http3,
            preload_list: options.preload_list,
            exposed_files: options.exposed_files.then_some(own_paths),
        },
        &AtomicBool::new(false),
        |progress| show_progress(&progress),
    );
    // A scan of one address that failed has nothing to report.
    if let Some(failure) = scan.only_failure() {
        return report_failure(failure);
    }
    finish(&scan, &options, token.as_ref(), baseline.as_ref(), judge)
}

/// The text of `--help` and `--version`, which work only on their own.
fn about(args: &[OsString]) -> Option<String> {
    match args {
        [] => Some(t("cli.help").to_owned()),
        [arg] if arg == "--help" || arg == "-h" => Some(t("cli.help").to_owned()),
        // Every format the program writes, so a CI log shows what produced a file.
        [arg] if arg == "--version" => Some(
            t("cli.version")
                .replace("{version}", env!("CARGO_PKG_VERSION"))
                .replace("{report}", &scan::SCHEMA_VERSION.to_string())
                .replace("{project}", &project::PROJECT_SCHEMA_VERSION.to_string()),
        ),
        _ => None,
    }
}

/// Shows a saved report, alone or compared with a second one. Sends nothing.
fn show_saved(path: &Path, options: &Options) -> Result<u8, &'static str> {
    let load = |path: &Path| header_audit::import::load_scan(path).map_err(|e| e.key());
    let report = load(path)?;
    if let Some(second) = &options.comparison_path {
        return print_comparison(&report, &load(second)?, ComparisonSides::Files, None);
    }
    if let Some(baseline) = &options.baseline_path {
        let baseline = load(baseline)?;
        return print_comparison(&baseline, &report, ComparisonSides::SavedBaseline, None);
    }
    if let Some(check) = options.bug_report {
        print_bug_report(&report, check, true)?;
        return Ok(scan_code(&report, report.warnings() > 0));
    }
    print_scan(&report, true, options.status_filter, None)
}

/// The problem of one check on stdout, to paste into a ticket, or a line on stderr that
/// says why there is none.
fn print_bug_report(scan: &ScanRun, check: &str, imported: bool) -> Result<(), &'static str> {
    let Some(report) = bug_report::for_check(scan, check, imported, Language::En) else {
        let name = t(&format!("check.{check}")).to_owned();
        return note(&t("cli.bugReportNone").replace("{check}", &name));
    };
    to_stdout(|out| write!(out, "{report}"))
}

/// Pages found on a site or in a file, which stand in for the address list. The run
/// ends here when nothing was found or the pages were only to be saved as a list.
fn find_pages(options: &Options) -> Next<Option<FoundPages>> {
    let on_a_site = match (&options.find_pages, &options.sitemap) {
        (Some(address), _) => Some((address, LookIn::LinksAndSitemaps)),
        (None, Some(address)) => Some((address, LookIn::Sitemaps)),
        (None, None) => None,
    };
    let result = if let Some((address, look_in)) = on_a_site {
        let (plan, searching) = match look_in {
            LookIn::LinksAndSitemaps => ("cli.dryRunFindPages", "pages.statusSearching"),
            LookIn::Sitemaps => ("cli.dryRunSitemap", "cli.pagesSearching"),
        };
        // Checked before it is shown, so only an address reaches the terminal.
        let shown = header_audit::parse_target(address).map_err(|error| error.key())?;
        let shown = scan::address(&shown);
        if options.dry_run {
            let line = t(plan).replace("{address}", &shown);
            writeln!(io::stdout().lock(), "{line}").map_err(|_| "error.output")?;
            return Ok(Break(0));
        }
        note(&t(searching).replace("{address}", &shown))?;
        pages::find_on_site(address, look_in, &AtomicBool::new(false))
    } else if let Some(path) = &options.pages_path {
        pages::read_pages_file(path)
    } else {
        return Ok(Continue(None));
    };
    let found = match result {
        Ok(found) => found,
        Err(error) => return report_problem(&error.message()).map(Break),
    };
    if !explain_found(&found)? {
        return Ok(Break(2));
    }
    let Some(path) = &options.save_list_path else {
        return Ok(Continue(Some(found)));
    };
    if let Err(error) = pages::save_url_list(&found, path) {
        return report_problem(&error.message()).map(Break);
    }
    let count = found.suggested.len().to_string();
    note(&t("cli.pagesSaved").replace("{count}", &count))?;
    Ok(Break(0))
}

/// The addresses and settings of the scan, checked before anything is sent.
fn prepare(options: &Options, found: Option<&FoundPages>) -> Next<Job> {
    if let Some(path) = &options.project_path {
        return open_project(path, options.bearer_stdin);
    }
    let listed = options
        .list_path
        .as_ref()
        .map(|path| scan::read_address_list(path))
        .transpose()?;
    let inputs: Vec<&str> = match (found, &listed) {
        (Some(found), _) => found.suggested_addresses(),
        (None, Some(listed)) => listed.iter().map(|item| item.address.as_str()).collect(),
        (None, None) => options.targets.iter().map(String::as_str).collect(),
    };
    match ScanPlan::new(&inputs, options.bearer_stdin) {
        Ok(plan) => Ok(Continue(Job {
            plan,
            probe_http3: options.probe_http3,
            accepted: AcceptedWarnings::default(),
        })),
        Err(error) => report_plan_error(error, listed.as_deref()).map(Break),
    }
}

fn open_project(path: &Path, bearer_stdin: bool) -> Next<Job> {
    let project = match project::load_project(path) {
        Ok(project) => project,
        Err(error) => return report_problem(&error.message(Language::En)).map(Break),
    };
    // The token flag must say what the project does, so a token is never read for
    // a project that sends none, and never missing from one that needs it.
    match (project.plan().authentication(), bearer_stdin) {
        (RequestAuthentication::Bearer, false) => return Err("error.projectToken"),
        (RequestAuthentication::None, true) => return Err("error.projectNoToken"),
        _ => {}
    }
    Ok(Continue(Job {
        plan: project.plan().clone(),
        probe_http3: project.probe_http3(),
        accepted: project.accepted().clone(),
    }))
}

fn save_project(job: Job, path: &Path) -> Result<u8, &'static str> {
    let project = ScanProject::new(job.plan, job.probe_http3, job.accepted);
    if let Err(error) = project::save_project(&project, path, SaveMode::NewFile) {
        return report_problem(&error.message(Language::En));
    }
    note(t("cli.projectSaved"))?;
    Ok(0)
}

fn read_token() -> Result<BearerToken, &'static str> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("error.tokenTerminal");
    }
    BearerToken::read_from(&mut stdin.lock()).map_err(|e| e.key())
}

/// A line on stderr for each address of several, and at the start of each list of
/// exposed files, which can take a minute, so a long scan shows where it is. Single
/// requests and each request of a list say nothing.
fn show_progress(progress: &Progress) {
    let line = match &progress.step {
        Step::Page if progress.total > 1 => t("cli.progress")
            .replace("{position}", &progress.position.to_string())
            .replace("{total}", &progress.total.to_string())
            .replace("{address}", &progress.address),
        Step::ExposedFiles {
            place,
            sent: 0,
            total,
        } => t("cli.progressExposedFiles")
            .replace("{place}", place)
            .replace("{total}", &total.to_string()),
        Step::Listings { sent: 0, total } => {
            t("cli.progressListings").replace("{total}", &total.to_string())
        }
        Step::SourceMaps { sent: 0, total } => {
            t("cli.progressSourceMaps").replace("{total}", &total.to_string())
        }
        _ => return,
    };
    // A closed stderr must not stop a scan whose result goes elsewhere.
    let _ = writeln!(io::stderr().lock(), "{line}");
}

/// Why the only address of a scan has no report, with its HTTP/3 answer if one came.
fn report_failure(failure: &InspectionFailure) -> Result<u8, &'static str> {
    let Some(probe) = failure.initial_origin_probe else {
        return Err(failure.key);
    };
    note(t(failure.key))?;
    note(&format!(
        "{}: {}",
        t("protocol.initialProbe"),
        t(header_audit::protocol::probe_key(probe))
    ))?;
    Ok(2)
}

/// Writes the result where the options say: text on stdout, a report on stdout, or a
/// report file.
fn finish(
    scan: &ScanRun,
    options: &Options,
    token: Option<&BearerToken>,
    baseline: Option<&ScanRun>,
    judge: Judge<'_>,
) -> Result<u8, &'static str> {
    let compare =
        |baseline| print_comparison(baseline, scan, ComparisonSides::AuditBaseline, Some(judge));
    if let Some(check) = options.bug_report {
        print_bug_report(scan, check, false)?;
        explain_accepted(scan, judge)?;
        return Ok(scan_code(scan, judge.review(scan).open() > 0));
    }
    let Some(format) = options.format else {
        return match baseline {
            Some(baseline) => compare(baseline),
            None => print_scan(scan, false, options.status_filter, Some(judge)),
        };
    };
    let code = scan_code(scan, judge.review(scan).open() > 0);
    let file = options
        .output_path
        .as_ref()
        .filter(|p| p.as_os_str() != "-");
    let Some(path) = file else {
        let bytes = render_scan(scan, format, Language::En).map_err(|e| e.key())?;
        to_stdout(|out| out.write_all(&bytes))?;
        explain_accepted(scan, judge)?;
        return Ok(code);
    };
    if options.include_token {
        let token = token.ok_or("error.tokenExport")?;
        save_scan_with_token(scan, format, Language::En, path, token)
    } else {
        save_scan(scan, format, Language::En, path)
    }
    .map_err(|e| e.key())?;
    note(t("export.saved"))?;
    match baseline {
        Some(baseline) => compare(baseline),
        None => explain_accepted(scan, judge).map(|()| code),
    }
}

/// Writes a result to stdout. On its own, stdout hands each line to the system as soon as
/// it ends, and the text of twenty addresses can have tens of thousands of them.
fn to_stdout(
    write: impl FnOnce(&mut BufWriter<StdoutLock<'_>>) -> io::Result<()>,
) -> Result<(), &'static str> {
    let mut out = BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, io::stdout().lock());
    // Dropping the buffer would write the rest too, and say nothing when that fails.
    write(&mut out)
        .and_then(|()| out.flush())
        .map_err(|_| "error.output")
}

/// One line on stderr, beside a result that goes to stdout or a file.
fn note(text: &str) -> Result<(), &'static str> {
    writeln!(io::stderr().lock(), "{text}").map_err(|_| "error.output")
}

/// Says what in a file or on a site is wrong and ends the run.
fn report_problem(message: &str) -> Result<u8, &'static str> {
    note(message)?;
    Ok(2)
}

/// A report file keeps every warning. When the project accepts some of them, stderr
/// says so, so a log shows why a scan with warnings can exit 0.
fn explain_accepted(scan: &ScanRun, judge: Judge) -> Result<(), &'static str> {
    if judge.accepted().is_empty() {
        return Ok(());
    }
    write_accepted_summary(&mut io::stderr().lock(), scan, judge, Style::new(false))
        .map_err(|_| "error.output")
}

/// Names the address at fault: its line in a list file, or its place among the arguments.
fn report_plan_error(
    error: PlanError,
    listed: Option<&[ListedAddress]>,
) -> Result<u8, &'static str> {
    let Some(index) = error.index else {
        return Err(error.key);
    };
    let message = match listed {
        Some(listed) => t("cli.lineError").replace("{line}", &listed[index].line.to_string()),
        None => t("cli.addressError").replace("{position}", &(index + 1).to_string()),
    }
    .replace("{message}", t(error.key));
    writeln!(io::stderr().lock(), "{message}").map_err(|_| "error.output")?;
    Ok(2)
}

/// Writes what was found and what was left out to stderr. False when nothing usable
/// was found, after saying why.
fn explain_found(found: &FoundPages) -> Result<bool, &'static str> {
    let mut err = io::stderr().lock();
    let mut line = |text: &str| writeln!(err, "{text}").map_err(|_| "error.output");
    line(&found.summary())?;
    for note in found.note_lines() {
        line(&note)?;
    }
    if found.pages.is_empty() {
        line(t("pages.noPages"))?;
        return Ok(false);
    }
    Ok(true)
}

/// An address without a report makes the scan incomplete, which outranks warnings,
/// so a gate never passes on a partial result.
fn scan_code(scan: &ScanRun, warnings: bool) -> u8 {
    if scan.failures() > 0 {
        INCOMPLETE
    } else {
        u8::from(warnings)
    }
}

/// Exit 0 for a comparison of two files. Against a baseline, exit 1 for any new warning
/// the project does not accept, or 3 when the newer scan is incomplete.
fn print_comparison(
    first: &ScanRun,
    second: &ScanRun,
    sides: ComparisonSides,
    accepted: Option<Judge>,
) -> Result<u8, &'static str> {
    let result = header_audit::comparison::compare_scans(first, second).map_err(|e| e.key())?;
    let style = Style::new(color_output());
    to_stdout(|out| write_comparison(out, &result, sides, accepted, style))?;
    let open = accepted.map_or(result.new_warnings, |judge| {
        judge.open_new_warnings(&result)
    });
    Ok(match sides {
        ComparisonSides::Files => 0,
        _ => scan_code(second, open > 0),
    })
}

/// Exit 1 for any warning the project does not accept, or 3 for an incomplete scan.
fn print_scan(
    scan: &ScanRun,
    imported: bool,
    status_filter: Option<Status>,
    accepted: Option<Judge>,
) -> Result<u8, &'static str> {
    let style = Style::new(color_output());
    to_stdout(|out| write_scan(out, scan, imported, status_filter, accepted, style))?;
    let open = accepted.map_or(scan.warnings(), |judge| judge.review(scan).open());
    Ok(scan_code(scan, open > 0))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(key) => {
            let _ = writeln!(io::stderr().lock(), "{}", t(key));
            ExitCode::from(2)
        }
    }
}
