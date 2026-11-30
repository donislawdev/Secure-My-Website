#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod state;

use header_audit::{
    export::{ReportFormat, save_scan, save_scan_with_token},
    scan::{self, Progress, ScanFailure, ScanPlan, ScanRun},
    text::Language,
};
use state::ApplicationState;
use tauri::{State, ipc::Channel};
use tauri_plugin_dialog::DialogExt;

/// Checks the addresses in order. The whole list is checked before any request, so
/// an invalid address sends nothing. A scan of one address that fails returns its
/// reason instead of a result, as the CLI does.
#[tauri::command]
async fn audit_scan(
    urls: Vec<String>,
    bearer_token: Option<String>,
    probe_http3: Option<bool>,
    on_progress: Channel<Progress>,
    state: State<'_, ApplicationState>,
) -> Result<ScanRun, ScanFailure> {
    let token = bearer_token
        .map(header_audit::auth::BearerToken::new)
        .transpose()
        .map_err(|e| e.key());
    let guard = state.begin_audit()?;
    let token = token?;
    let plan = ScanPlan::new(&urls, token.is_some())?;
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let scan = scan::run(
            &plan,
            token.as_ref(),
            probe_http3.unwrap_or(false),
            state.stop_flag(),
            |index| {
                // Progress is a convenience. A closed window must not stop the scan.
                let _ = on_progress.send(plan.progress(index));
            },
        );
        if let Some(failure) = scan.only_failure() {
            return Err(failure.into());
        }
        state.complete_audit(&scan, token)?;
        Ok(scan)
    })
    .await
    .map_err(|_| "error.worker")?
}

/// Stops the running scan before its next address. The current address finishes.
#[tauri::command]
fn stop_scan(state: State<'_, ApplicationState>) {
    state.request_stop();
}

#[tauri::command]
async fn open_report(
    window: tauri::WebviewWindow,
    state: State<'_, ApplicationState>,
    language: Language,
) -> Result<Option<ScanRun>, &'static str> {
    let guard = state.begin_import()?;
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let Some(report) = pick_report(&window, language, "import.title")? else {
            return Ok(None);
        };
        state.complete_import(&report)?;
        Ok(Some(report))
    })
    .await
    .map_err(|_| "error.worker")?
}

fn pick_report(
    window: &tauri::WebviewWindow,
    language: Language,
    title: &str,
) -> Result<Option<ScanRun>, &'static str> {
    let path = window
        .dialog()
        .file()
        .set_parent(window)
        .set_title(language.text(title))
        .add_filter(language.text("import.fileType"), &["json"])
        .blocking_pick_file();
    let Some(path) = path else { return Ok(None) };
    let path = path.into_path().map_err(|_| "error.importRead")?;
    header_audit::import::load_scan(&path)
        .map(Some)
        .map_err(|e| e.key())
}

#[tauri::command]
async fn compare_report(
    window: tauri::WebviewWindow,
    state: State<'_, ApplicationState>,
    language: Language,
) -> Result<Option<header_audit::comparison::ScanComparison>, &'static str> {
    let (guard, current, opened) = state.begin_comparison()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let title = if opened {
            "compare.action"
        } else {
            "compare.savedAction"
        };
        let Some(chosen) = pick_report(&window, language, title)? else {
            return Ok(None);
        };
        state::compare_with_shown(&current, opened, &chosen).map(Some)
    })
    .await
    .map_err(|_| "error.worker")?
}

#[tauri::command]
async fn export_report(
    window: tauri::WebviewWindow,
    state: State<'_, ApplicationState>,
    format: ReportFormat,
    include_token: Option<bool>,
    language: Language,
) -> Result<bool, &'static str> {
    let state::ExportSnapshot { guard, scan, token } =
        state.begin_export(include_token.unwrap_or(false))?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let path = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(language.text("export.dialogTitle"))
            .add_filter(language.text(format.label_key()), &[format.extension()])
            .set_file_name(format!("header-audit.{}", format.extension()))
            .blocking_save_file();
        let Some(path) = path else { return Ok(false) };
        let path = path.into_path().map_err(|_| "error.exportPath")?;
        if let Some(token) = token {
            save_scan_with_token(&scan, format, language, &path, &token)
        } else {
            save_scan(&scan, format, language, &path)
        }
        .map_err(|e| e.key())?;
        Ok(true)
    })
    .await
    .map_err(|_| "error.worker")?
}

/// Which view the window opens with. The component catalogue is a development
/// view for checking every control in every state, reached only by a launch flag.
#[tauri::command]
fn launch_view() -> &'static str {
    if std::env::args_os()
        .skip(1)
        .any(|argument| argument == "--component-catalog")
    {
        "catalog"
    } else {
        "app"
    }
}

fn main() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(ApplicationState::default())
        .invoke_handler(tauri::generate_handler![
            audit_scan,
            stop_scan,
            export_report,
            open_report,
            compare_report,
            launch_view
        ])
        .run(tauri::generate_context!());
    if result.is_err() {
        eprintln!("{}", header_audit::text::english("error.desktopStartup"));
        std::process::exit(2);
    }
}
