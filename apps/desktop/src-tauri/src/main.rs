#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod state;

use header_audit::{
    export::{ReportFormat, save_report, save_report_with_token},
    text::Language,
};
use state::ApplicationState;
use tauri::State;
use tauri_plugin_dialog::DialogExt;

#[tauri::command]
async fn audit_url(
    url: String,
    bearer_token: Option<String>,
    probe_http3: Option<bool>,
    state: State<'_, ApplicationState>,
) -> Result<header_audit::Report, header_audit::InspectionFailure> {
    let token = bearer_token
        .map(header_audit::auth::BearerToken::new)
        .transpose()
        .map_err(|e| e.key());
    let guard = state.begin_audit()?;
    let token = token?;
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let audit = header_audit::inspect(&url, token.as_ref(), probe_http3.unwrap_or(false))?;
        state.complete_audit(&audit, token)?;
        Ok(audit)
    })
    .await
    .map_err(|_| "error.worker")?
}

#[tauri::command]
async fn open_report(
    window: tauri::WebviewWindow,
    state: State<'_, ApplicationState>,
    language: Language,
) -> Result<Option<header_audit::Report>, &'static str> {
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
) -> Result<Option<header_audit::Report>, &'static str> {
    let path = window
        .dialog()
        .file()
        .set_parent(window)
        .set_title(language.text(title))
        .add_filter(language.text("import.fileType"), &["json"])
        .blocking_pick_file();
    let Some(path) = path else { return Ok(None) };
    let path = path.into_path().map_err(|_| "error.importRead")?;
    header_audit::import::load_report(&path)
        .map(Some)
        .map_err(|e| e.key())
}

#[tauri::command]
async fn compare_report(
    window: tauri::WebviewWindow,
    state: State<'_, ApplicationState>,
    language: Language,
) -> Result<Option<header_audit::comparison::ReportComparison>, &'static str> {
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
    let state::ExportSnapshot {
        guard,
        report,
        token,
    } = state.begin_export(include_token.unwrap_or(false))?;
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
            save_report_with_token(&report, format, language, &path, &token)
        } else {
            save_report(&report, format, language, &path)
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
            audit_url,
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
