mod color;

use color::color_output;
use header_audit::{
    Status,
    auth::BearerToken,
    export::{ReportFormat, render_scan, save_scan, save_scan_with_token},
    render::terminal::{ComparisonSides, Style, write_comparison, write_scan},
    scan::{self, ListedAddress, PlanError, ScanPlan, ScanRun},
    text::{Language, english as t},
};
use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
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
    let mut format = None;
    let mut output_path = None;
    let mut report_path = None;
    let mut comparison_path = None;
    let mut baseline_path = None;
    let mut list_path = None;
    let mut status_filter = None;
    let mut dry_run = false;
    let mut bearer_stdin = false;
    let mut include_token = false;
    let mut probe_http3 = false;
    let mut targets = Vec::new();
    let mut arguments = args.iter();
    while let Some(arg) = arguments.next() {
        let arg = arg.to_str().ok_or("error.arguments")?;
        if matches!(arg, "--json" | "--markdown" | "--html") && format.is_none() {
            format = Some(match arg {
                "--json" => ReportFormat::Json,
                "--markdown" => ReportFormat::Markdown,
                _ => ReportFormat::Html,
            });
        } else if arg == "--include-token" && !include_token {
            include_token = true;
        } else if arg == "--dry-run" && !dry_run {
            dry_run = true;
        } else if arg == "--probe-http3" && !probe_http3 {
            probe_http3 = true;
        } else if arg == "--bearer-stdin" && !bearer_stdin {
            bearer_stdin = true;
        } else if arg == "--status" && status_filter.is_none() {
            status_filter = Some(match arguments.next().and_then(|value| value.to_str()) {
                Some("pass") => Status::Pass,
                Some("warning") => Status::Warning,
                Some("review") => Status::Review,
                Some("info") => Status::Info,
                Some("not-applicable") => Status::NotApplicable,
                _ => return Err("error.statusFilter"),
            });
        } else if arg == "--output" && output_path.is_none() {
            let path = arguments.next().ok_or("error.arguments")?;
            if path.is_empty()
                || path
                    .to_str()
                    .is_some_and(|s| s != "-" && s.starts_with('-'))
            {
                return Err("error.arguments");
            }
            output_path = Some(PathBuf::from(path));
        } else if matches!(arg, "--report" | "--compare" | "--baseline" | "--url-list") {
            let slot = match arg {
                "--report" => &mut report_path,
                "--compare" => &mut comparison_path,
                "--baseline" => &mut baseline_path,
                _ => &mut list_path,
            };
            let path = arguments.next().ok_or("error.arguments")?;
            if slot.is_some() || path.is_empty() || path.as_encoded_bytes().starts_with(b"-") {
                return Err("error.arguments");
            }
            *slot = Some(PathBuf::from(path));
        } else if arg.starts_with('-') {
            return Err("error.arguments");
        } else {
            targets.push(arg);
        }
    }
    if include_token
        && (!bearer_stdin
            || output_path
                .as_ref()
                .is_none_or(|path| path.as_os_str() == "-"))
    {
        return Err("error.tokenExport");
    }
    if (output_path.is_some() && format.is_none()) || (status_filter.is_some() && format.is_some())
    {
        return Err("error.arguments");
    }
    if comparison_path.is_some() && (report_path.is_none() || status_filter.is_some()) {
        return Err("error.arguments");
    }
    if baseline_path.is_some() && (comparison_path.is_some() || status_filter.is_some()) {
        return Err("error.arguments");
    }
    // The comparison takes stdout, so a report in a file format needs a file of its own.
    if baseline_path.is_some()
        && report_path.is_none()
        && format.is_some()
        && output_path
            .as_ref()
            .is_none_or(|path| path.as_os_str() == "-")
    {
        return Err("error.baselineOutput");
    }
    if let Some(path) = report_path {
        if !targets.is_empty()
            || list_path.is_some()
            || bearer_stdin
            || probe_http3
            || format.is_some()
            || dry_run
        {
            return Err("error.arguments");
        }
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
    // The addresses come from the arguments or from a file, never from both.
    let listed: Option<Vec<ListedAddress>> = match list_path {
        Some(_) if !targets.is_empty() => return Err("error.arguments"),
        Some(path) => Some(scan::read_address_list(&path)?),
        None if targets.is_empty() => return Err("error.arguments"),
        None => None,
    };
    let inputs: Vec<&str> = match &listed {
        Some(listed) => listed.iter().map(|item| item.address.as_str()).collect(),
        None => targets,
    };
    let plan = match ScanPlan::new(&inputs, bearer_stdin) {
        Ok(plan) => plan,
        Err(error) => return report_plan_error(error, listed.as_deref()),
    };
    // Read before the token and the network, so a missing or invalid baseline costs nothing.
    let baseline = baseline_path
        .as_ref()
        .map(|path| header_audit::import::load_scan(path).map_err(|e| e.key()))
        .transpose()?;
    if dry_run {
        let path = output_path.as_ref().ok_or("error.arguments")?;
        let format = format.ok_or("error.arguments")?;
        let addresses: Vec<String> = plan
            .addresses()
            .iter()
            .enumerate()
            .map(|(index, address)| format!("  {}. {address}", index + 1))
            .collect();
        let plan_text = t("cli.dryRun")
            .replace("{count}", &plan.addresses().len().to_string())
            .replace("{addresses}", &addresses.join("\n"))
            .replace("{format}", format.extension())
            .replace(
                "{authentication}",
                t(if bearer_stdin {
                    "auth.bearer"
                } else {
                    "auth.none"
                }),
            )
            .replace("{destination}", &format!("{:?}", path.as_os_str()));
        writeln!(io::stdout().lock(), "{plan_text}").map_err(|_| "error.output")?;
        if probe_http3 {
            writeln!(io::stdout().lock(), "{}", t("protocol.probeHelp"))
                .map_err(|_| "error.output")?;
        }
        if include_token {
            writeln!(io::stdout().lock(), "{}", t("export.includeToken"))
                .map_err(|_| "error.output")?;
        }
        if let Some(path) = &baseline_path {
            let line =
                t("cli.dryRunBaseline").replace("{path}", &format!("{:?}", path.as_os_str()));
            writeln!(io::stdout().lock(), "{line}").map_err(|_| "error.output")?;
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
