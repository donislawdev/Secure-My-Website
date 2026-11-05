#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod state;

use header_audit::{
    export::{ReportFormat, save_report},
    text::Language,
};
use state::ApplicationState;
use tauri::State;
use tauri_plugin_dialog::DialogExt;

#[tauri::command]
async fn audit_url(
    url: String,
    bearer_token: Option<String>,
    state: State<'_, ApplicationState>,
) -> Result<header_audit::Report, &'static str> {
    let token = bearer_token
        .map(header_audit::auth::BearerToken::new)
        .transpose()
        .map_err(|e| e.key());
    let guard = state.begin_audit()?;
    let token = token?;
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let report = match token {
            Some(token) => header_audit::audit_with_bearer(&url, token),
            None => header_audit::audit(&url),
        }
        .map_err(|e| e.key())?;
        state.complete_audit(&report)?;
        Ok(report)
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
    let (guard, first) = state.begin_comparison()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let Some(second) = pick_report(&window, language, "compare.action")? else {
            return Ok(None);
        };
        header_audit::comparison::compare(&first, &second)
            .map(Some)
            .map_err(|e| e.key())
    })
    .await
    .map_err(|_| "error.worker")?
}

#[tauri::command]
async fn export_report(
    window: tauri::WebviewWindow,
    state: State<'_, ApplicationState>,
    format: ReportFormat,
    language: Language,
) -> Result<bool, &'static str> {
    let (guard, report) = state.begin_export()?;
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
        save_report(&report, format, language, &path).map_err(|e| e.key())?;
        Ok(true)
    })
    .await
    .map_err(|_| "error.worker")?
}

fn main() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(ApplicationState::default())
        .invoke_handler(tauri::generate_handler![
            audit_url,
            export_report,
            open_report,
            compare_report
        ])
        .run(tauri::generate_context!());
    if result.is_err() {
        eprintln!("{}", header_audit::text::english("error.desktopStartup"));
        std::process::exit(2);
    }
}
