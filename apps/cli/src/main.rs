mod color;
mod options;

use color::color_output;
use header_audit::{
    Status,
    accepted::{self, AcceptedWarnings, Judge},
    auth::{BearerToken, RequestAuthentication},
    export::{render_scan, save_scan, save_scan_with_token},
    exposed_files::{self, FILES as EXPOSED_FILES, MISSING_PAGE, OwnPaths},
    pages::{self, FoundPages, PagesError},
    project::{self, ProjectError, SaveMode, ScanProject},
    render::terminal::{
        ComparisonSides, Style, write_accepted_summary, write_comparison, write_scan,
    },
    scan::{self, ListedAddress, PlanError, Progress, ScanOptions, ScanPlan, ScanRun, Step},
    text::{Language, english as t},
};
use options::Options;
use std::{
    io::{self, IsTerminal, Write},
    process::ExitCode,
    sync::atomic::AtomicBool,
};

/// Exit code of a scan in which at least one address has no report.
const INCOMPLETE: u8 = 3;

fn run() -> Result<u8, &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() || (args.len() == 1 && (args[0] == "--help" || args[0] == "-h")) {
        writeln!(io::stdout().lock(), "{}", t("cli.help")).map_err(|_| "error.output")?;
        return Ok(0);
    }
    if args.len() == 1 && args[0] == "--version" {
        // Every format the program writes, so a CI log shows what produced a file.
        let line = t("cli.version")
            .replace("{version}", env!("CARGO_PKG_VERSION"))
            .replace("{report}", &scan::SCHEMA_VERSION.to_string())
            .replace("{project}", &project::PROJECT_SCHEMA_VERSION.to_string());
        writeln!(io::stdout().lock(), "{line}").map_err(|_| "error.output")?;
        return Ok(0);
    }
    let Options {
        format,
        output_path,
        report_path,
        comparison_path,
        baseline_path,
        list_path,
        project_path,
        save_project_path,
        sitemap,
        pages_path,
        save_list_path,
        status_filter,
        dry_run,
        bearer_stdin,
        include_token,
        probe_http3,
        exposed_files,
        own_paths_path,
        targets,
    } = options::parse(&args)?;
    if let Some(path) = report_path {
        let report = header_audit::import::load_scan(&path).map_err(|e| e.key())?;
        if let Some(second_path) = comparison_path {
            let second = header_audit::import::load_scan(&second_path).map_err(|e| e.key())?;
            return print_comparison(&report, &second, ComparisonSides::Files, None);
        }
        if let Some(baseline_path) = baseline_path {
            let baseline = header_audit::import::load_scan(&baseline_path).map_err(|e| e.key())?;
            return print_comparison(&baseline, &report, ComparisonSides::SavedBaseline, None);
        }
        return print_scan(&report, true, status_filter, None);
    }
    // Pages found in a sitemap or a file stand in for the address list.
    let found = if let Some(address) = &sitemap {
        if dry_run {
            // A dry run sends nothing, so only the address is checked.
            header_audit::parse_target(address).map_err(|error| error.key())?;
            let line = t("cli.dryRunSitemap").replace("{address}", address);
            writeln!(io::stdout().lock(), "{line}").map_err(|_| "error.output")?;
            return Ok(0);
        }
        let line = t("cli.pagesSearching").replace("{address}", address);
        writeln!(io::stderr().lock(), "{line}").map_err(|_| "error.output")?;
        match pages::find_on_site(address, &AtomicBool::new(false)) {
            Ok(found) => Some(found),
            Err(error) => return report_pages_error(error),
        }
    } else if let Some(path) = &pages_path {
        match pages::read_pages_file(path) {
            Ok(found) => Some(found),
            Err(error) => return report_pages_error(error),
        }
    } else {
        None
    };
    if let Some(found) = &found {
        if !explain_found(found)? {
            return Ok(2);
        }
        if let Some(path) = &save_list_path {
            if let Err(error) = pages::save_url_list(found, path) {
                return report_pages_error(error);
            }
            let line = t("cli.pagesSaved").replace("{count}", &found.suggested.len().to_string());
            writeln!(io::stderr().lock(), "{line}").map_err(|_| "error.output")?;
            return Ok(0);
        }
    }
    let (plan, probe_http3, accepted) = if let Some(path) = &project_path {
        let project = match project::load_project(path) {
            Ok(project) => project,
            Err(error) => return report_project_error(&error),
        };
        // The token flag must say what the project does, so a token is never read for
        // a project that sends none, and never missing from one that needs it.
        match (project.plan().authentication(), bearer_stdin) {
            (RequestAuthentication::Bearer, false) => return Err("error.projectToken"),
            (RequestAuthentication::None, true) => return Err("error.projectNoToken"),
            _ => {}
        }
        (
            project.plan().clone(),
            project.probe_http3(),
            project.accepted().clone(),
        )
    } else if let Some(found) = &found {
        match ScanPlan::new(&found.suggested_addresses(), bearer_stdin) {
            Ok(plan) => (plan, probe_http3, AcceptedWarnings::default()),
            Err(error) => return report_plan_error(error, None),
        }
    } else {
        let listed = list_path
            .map(|path| scan::read_address_list(&path))
            .transpose()?;
        let inputs: Vec<&str> = match &listed {
            Some(listed) => listed.iter().map(|item| item.address.as_str()).collect(),
            None => targets.iter().map(String::as_str).collect(),
        };
        match ScanPlan::new(&inputs, bearer_stdin) {
            Ok(plan) => (plan, probe_http3, AcceptedWarnings::default()),
            Err(error) => return report_plan_error(error, listed.as_deref()),
        }
    };
    // One day for the whole run, so a scan that passes midnight judges every warning alike.
    let judge = accepted.on(accepted::today());
    if let Some(path) = save_project_path {
        let project = ScanProject::new(plan, probe_http3, accepted);
        if let Err(error) = project::save_project(&project, &path, SaveMode::NewFile) {
            return report_project_error(&error);
        }
        writeln!(io::stderr().lock(), "{}", t("cli.projectSaved")).map_err(|_| "error.output")?;
        return Ok(0);
    }
    // Read before the token and the network, so a wrong path costs no request.
    let own_paths = match own_paths_path.map(|path| exposed_files::read_own_paths(&path)) {
        Some(Err(error)) => {
            writeln!(io::stderr().lock(), "{}", error.message(Language::En))
                .map_err(|_| "error.output")?;
            return Ok(2);
        }
        Some(Ok(paths)) => paths,
        None => OwnPaths::default(),
    };
    // Read before the token and the network, so a missing or invalid baseline costs nothing.
    let baseline = baseline_path
        .as_ref()
        .map(|path| header_audit::import::load_scan(path).map_err(|e| e.key()))
        .transpose()?;
    if dry_run {
        let addresses: Vec<String> = plan
            .addresses()
            .iter()
            .enumerate()
            .map(|(index, address)| format!("  {}. {address}", index + 1))
            .collect();
        let mut out = io::stdout().lock();
        let mut line = |text: &str| writeln!(out, "{text}").map_err(|_| "error.output");
        line(
            &t("cli.dryRun")
                .replace("{count}", &plan.addresses().len().to_string())
                .replace(
                    "{addresses}",
                    &addresses.join(
                        "
",
                    ),
                )
                .replace("{authentication}", t(plan.authentication().key())),
        )?;
        if let Some(path) = &project_path {
            line(&t("cli.dryRunProject").replace("{path}", &format!("{:?}", path.as_os_str())))?;
        }
        match (format, &output_path) {
            (Some(format), Some(path)) => line(
                &t("cli.dryRunFile")
                    .replace("{format}", format.extension())
                    .replace("{destination}", &format!("{:?}", path.as_os_str())),
            )?,
            _ => line(t("cli.dryRunText"))?,
        }
        line(t("cli.dryRunLimits"))?;
        if !accepted.is_empty() {
            let count = accepted.as_slice().len().to_string();
            line(&t("cli.dryRunAccepted").replace("{count}", &count))?;
            let ended = judge.ended();
            if ended > 0 {
                line(&t("cli.dryRunAcceptedEnded").replace("{count}", &ended.to_string()))?;
            }
        }
        if probe_http3 {
            line(t("protocol.probeHelp"))?;
        }
        if exposed_files {
            let paths: Vec<_> = std::iter::once(MISSING_PAGE)
                .chain(EXPOSED_FILES.iter().map(|file| file.path))
                .collect();
            line(&t("exposedFiles.dryRun").replace("{paths}", &paths.join(", ")))?;
            if !own_paths.is_empty() {
                let own = own_paths.as_slice().join(", ");
                line(&t("exposedFiles.dryRunOwn").replace("{paths}", &own))?;
            }
            // The folders and the scripts come from each page, so a dry run cannot
            // name them.
            line(
                &t("exposedFiles.dryRunListings")
                    .replace("{count}", &exposed_files::MAX_LISTING_FOLDERS.to_string()),
            )?;
            line(
                &t("exposedFiles.dryRunSourceMaps")
                    .replace("{count}", &exposed_files::MAX_SOURCE_MAPS.to_string()),
            )?;
        }
        if include_token {
            line(t("export.includeToken"))?;
        }
        if let Some(path) = &baseline_path {
            line(&t("cli.dryRunBaseline").replace("{path}", &format!("{:?}", path.as_os_str())))?;
        }
        return Ok(0);
    }
    let token = if bearer_stdin {
        let stdin = io::stdin();
        if stdin.is_terminal() {
            return Err("error.tokenTerminal");
        }
        let token = BearerToken::read_from(&mut stdin.lock()).map_err(|e| e.key())?;
        Some(token)
    } else {
        None
    };
    if let Some(found) = &found {
        let line = t("cli.pagesChecking").replace("{count}", &found.suggested.len().to_string());
        writeln!(io::stderr().lock(), "{line}").map_err(|_| "error.output")?;
    }
    let scan = scan::run(
        &plan,
        token.as_ref(),
        ScanOptions {
            probe_http3,
            exposed_files: exposed_files.then_some(own_paths),
        },
        &AtomicBool::new(false),
        |progress: Progress| {
            // A line on stderr for each address of several, and at the start of each
            // list of exposed files, which can take a minute, so a long scan shows
            // where it is. Single requests and each request of a list say nothing.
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
            let _ = writeln!(io::stderr().lock(), "{line}");
        },
    );
    // A scan of one address that failed has nothing to report.
    if let Some(failure) = scan.only_failure() {
        let Some(probe) = failure.initial_origin_probe else {
            return Err(failure.key);
        };
        let mut err = io::stderr().lock();
        writeln!(err, "{}", t(failure.key)).map_err(|_| "error.output")?;
        writeln!(
            err,
            "{}: {}",
            t("protocol.initialProbe"),
            t(header_audit::protocol::probe_key(probe))
        )
        .map_err(|_| "error.output")?;
        return Ok(2);
    }
    let Some(format) = format else {
        return match &baseline {
            Some(baseline) => {
                print_comparison(baseline, &scan, ComparisonSides::AuditBaseline, Some(judge))
            }
            None => print_scan(&scan, false, status_filter, Some(judge)),
        };
    };
    let code = scan_code(&scan, judge.review(&scan).open() > 0);
    if let Some(path) = output_path.filter(|p| p.as_os_str() != "-") {
        if include_token {
            save_scan_with_token(
                &scan,
                format,
                Language::En,
                &path,
                token.as_ref().ok_or("error.tokenExport")?,
            )
        } else {
            save_scan(&scan, format, Language::En, &path)
        }
        .map_err(|e| e.key())?;
        writeln!(io::stderr().lock(), "{}", t("export.saved")).map_err(|_| "error.output")?;
        return match &baseline {
            Some(baseline) => {
                print_comparison(baseline, &scan, ComparisonSides::AuditBaseline, Some(judge))
            }
            None => explain_accepted(&scan, judge).map(|()| code),
        };
    }
    let bytes = render_scan(&scan, format, Language::En).map_err(|e| e.key())?;
    io::stdout()
        .lock()
        .write_all(&bytes)
        .map_err(|_| "error.output")?;
    explain_accepted(&scan, judge)?;
    Ok(code)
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

fn report_pages_error(error: PagesError) -> Result<u8, &'static str> {
    writeln!(io::stderr().lock(), "{}", error.message()).map_err(|_| "error.output")?;
    Ok(2)
}

/// Says what in the project is wrong: the setting, the line or the address.
fn report_project_error(error: &ProjectError) -> Result<u8, &'static str> {
    writeln!(io::stderr().lock(), "{}", error.message(Language::En)).map_err(|_| "error.output")?;
    Ok(2)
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
    write_comparison(
        &mut io::stdout().lock(),
        &result,
        sides,
        accepted,
        Style::new(color_output()),
    )
    .map_err(|_| "error.output")?;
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
    write_scan(
        &mut io::stdout().lock(),
        scan,
        imported,
        status_filter,
        accepted,
        Style::new(color_output()),
    )
    .map_err(|_| "error.output")?;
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
