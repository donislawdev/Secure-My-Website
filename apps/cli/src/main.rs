mod color;
mod options;

use color::color_output;
use header_audit::{
    Status,
    auth::{BearerToken, RequestAuthentication},
    export::{render_scan, save_scan, save_scan_with_token},
    project::{self, ProjectError, SaveMode, ScanProject},
    render::terminal::{ComparisonSides, Style, write_comparison, write_scan},
    scan::{self, ListedAddress, PlanError, ScanPlan, ScanRun},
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
    let Options {
        format,
        output_path,
        report_path,
        comparison_path,
        baseline_path,
        list_path,
        project_path,
        save_project_path,
        status_filter,
        dry_run,
        bearer_stdin,
        include_token,
        probe_http3,
        targets,
    } = options::parse(&args)?;
    if let Some(path) = report_path {
        let report = header_audit::import::load_scan(&path).map_err(|e| e.key())?;
        if let Some(second_path) = comparison_path {
            let second = header_audit::import::load_scan(&second_path).map_err(|e| e.key())?;
            return print_comparison(&report, &second, ComparisonSides::Files);
        }
        if let Some(baseline_path) = baseline_path {
            let baseline = header_audit::import::load_scan(&baseline_path).map_err(|e| e.key())?;
            return print_comparison(&baseline, &report, ComparisonSides::SavedBaseline);
        }
        return print_scan(&report, true, status_filter);
    }
    let (plan, probe_http3) = if let Some(path) = &project_path {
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
        (project.plan().clone(), project.probe_http3())
    } else {
        let listed = list_path
            .map(|path| scan::read_address_list(&path))
            .transpose()?;
        let inputs: Vec<&str> = match &listed {
            Some(listed) => listed.iter().map(|item| item.address.as_str()).collect(),
            None => targets.iter().map(String::as_str).collect(),
        };
        match ScanPlan::new(&inputs, bearer_stdin) {
            Ok(plan) => (plan, probe_http3),
            Err(error) => return report_plan_error(error, listed.as_deref()),
        }
    };
    if let Some(path) = save_project_path {
        let project = ScanProject::new(plan, probe_http3);
        if let Err(error) = project::save_project(&project, &path, SaveMode::NewFile) {
            return report_project_error(&error);
        }
        writeln!(io::stderr().lock(), "{}", t("cli.projectSaved")).map_err(|_| "error.output")?;
        return Ok(0);
    }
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
        if probe_http3 {
            line(t("protocol.probeHelp"))?;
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
    let total = plan.addresses().len();
    let scan = scan::run(
        &plan,
        token.as_ref(),
        probe_http3,
        &AtomicBool::new(false),
        |index| {
            // One line per address on stderr, so a long scan shows where it is.
            if total > 1 {
                let progress = plan.progress(index);
                let line = t("cli.progress")
                    .replace("{position}", &progress.position.to_string())
                    .replace("{total}", &progress.total.to_string())
                    .replace("{address}", &progress.address);
                let _ = writeln!(io::stderr().lock(), "{line}");
            }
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
            Some(baseline) => print_comparison(baseline, &scan, ComparisonSides::AuditBaseline),
            None => print_scan(&scan, false, status_filter),
        };
    };
    let code = scan_code(&scan, scan.warnings() > 0);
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
            Some(baseline) => print_comparison(baseline, &scan, ComparisonSides::AuditBaseline),
            None => Ok(code),
        };
    }
    let bytes = render_scan(&scan, format, Language::En).map_err(|e| e.key())?;
    io::stdout()
        .lock()
        .write_all(&bytes)
        .map_err(|_| "error.output")?;
    Ok(code)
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

/// Exit 0 for a comparison of two files. Against a baseline, exit 1 for any new warning,
/// or 3 when the newer scan is incomplete.
fn print_comparison(
    first: &ScanRun,
    second: &ScanRun,
    sides: ComparisonSides,
) -> Result<u8, &'static str> {
    let result = header_audit::comparison::compare_scans(first, second).map_err(|e| e.key())?;
    write_comparison(
        &mut io::stdout().lock(),
        &result,
        sides,
        Style::new(color_output()),
    )
    .map_err(|_| "error.output")?;
    Ok(match sides {
        ComparisonSides::Files => 0,
        _ => scan_code(second, result.new_warnings > 0),
    })
}

fn print_scan(
    scan: &ScanRun,
    imported: bool,
    status_filter: Option<Status>,
) -> Result<u8, &'static str> {
    write_scan(
        &mut io::stdout().lock(),
        scan,
        imported,
        status_filter,
        Style::new(color_output()),
    )
    .map_err(|_| "error.output")?;
    Ok(scan_code(scan, scan.warnings() > 0))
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
