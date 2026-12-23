#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod scan_choices;
mod settings;
mod state;

use header_audit::{
    accepted::{AcceptedWarningInput, AcceptedWarnings},
    export::{ReportFormat, save_scan, save_scan_with_token},
    exposed_files::{self, OwnPaths, OwnPathsError},
    pages::{self, LookIn, PageChoice, PagesError},
    project::{self, OpenedProject, ProjectError, SaveMode, ScanProject},
    render::bug_report::SOURCE_PAGE,
    scan::{self, Progress, ScanFailure, ScanPlan, ScanRun},
    text::Language,
};
use scan_choices::ScanChoices;
use state::ApplicationState;
use std::{io::Write, path::Path};
use tauri::{Manager, State, ipc::Channel};
use tauri_plugin_dialog::DialogExt;

/// Checks the addresses in order. The whole list is checked before any request, so
/// an invalid address sends nothing. A scan of one address that fails returns its
/// reason instead of a result, as the CLI does.
#[tauri::command]
async fn audit_scan(
    urls: Vec<String>,
    bearer_token: Option<String>,
    choices: ScanChoices,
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
    let options = choices.into_options()?;
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let scan = scan::run(
            &plan,
            token.as_ref(),
            options,
            state.stop_flag(),
            |progress| {
                // Progress is a convenience. A closed window must not stop the scan.
                let _ = on_progress.send(progress);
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

/// Stops the running scan before its next address, where the current address
/// finishes, or the running search for pages at once.
#[tauri::command]
fn stop_scan(state: State<'_, ApplicationState>) {
    state.request_stop();
}

/// Finds the pages of a site in the links of the page at `input` and in the sitemaps of
/// the site, always without a token. `input` may also be the address of a sitemap.
#[tauri::command]
async fn find_pages(
    input: String,
    state: State<'_, ApplicationState>,
) -> Result<PageChoice, PagesError> {
    let guard = state.begin_search()?;
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        pages::find_on_site(&input, LookIn::LinksAndSitemaps, state.stop_flag())
            .map(|found| found.into_choice(None))
    })
    .await
    .map_err(|_| PagesError::from("error.worker"))?
}

/// Reads the pages listed in a sitemap, CSV file or text list chosen in a dialog.
/// Reading a file sends nothing.
#[tauri::command]
async fn open_pages_file(
    window: tauri::WebviewWindow,
    state: State<'_, ApplicationState>,
    language: Language,
) -> Result<Option<PageChoice>, PagesError> {
    let guard = state.begin_search()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let path = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(language.text("pages.fileDialog"))
            .add_filter(
                language.text("pages.fileType"),
                &["xml", "gz", "csv", "tsv", "txt"],
            )
            .blocking_pick_file();
        let Some(path) = path else { return Ok(None) };
        let path = path
            .into_path()
            .map_err(|_| PagesError::from("pages.fileRead"))?;
        let found = pages::read_pages_file(&path)?;
        Ok(Some(found.into_choice(Some(file_name(&path)))))
    })
    .await
    .map_err(|_| PagesError::from("error.worker"))?
}

/// The paths read from a file the user chose, and the name of that file.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OwnPathsChoice {
    file_name: String,
    paths: OwnPaths,
}

/// Reads a text file of paths chosen in a dialog. Nothing is requested: the paths
/// are asked only when a scan with exposed files runs.
#[tauri::command]
async fn open_own_paths(
    window: tauri::WebviewWindow,
    language: Language,
) -> Result<Option<OwnPathsChoice>, OwnPathsError> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(language.text("exposedFiles.ownDialog"))
            .add_filter(language.text("exposedFiles.ownFileType"), &["txt"])
            .blocking_pick_file();
        let Some(path) = path else { return Ok(None) };
        let path = path.into_path().map_err(|_| "error.ownPathsRead")?;
        let paths = exposed_files::read_own_paths(&path)?;
        Ok(Some(OwnPathsChoice {
            file_name: file_name(&path),
            paths,
        }))
    })
    .await
    .map_err(|_| "error.worker")?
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
            .set_file_name(format!("secure-my-website-report.{}", format.extension()))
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

/// Writes what a check found at one address of the shown result as a bug report. The
/// window copies it, and nothing is sent or saved.
#[tauri::command]
async fn bug_report(
    entry: usize,
    check: String,
    language: Language,
    state: State<'_, ApplicationState>,
) -> Result<String, &'static str> {
    state.bug_report(entry, &check, language)
}

/// Reads a project chosen in a dialog. Opening only fills the form: nothing is
/// requested, and the window never takes a token from a file.
#[tauri::command]
async fn open_project(
    window: tauri::WebviewWindow,
    language: Language,
) -> Result<Option<OpenedProject>, ProjectError> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(language.text("project.open"))
            .add_filter(language.text("project.fileType"), &["json"])
            .blocking_pick_file();
        let Some(path) = path else { return Ok(None) };
        let path = path.into_path().map_err(|_| "error.projectRead")?;
        let project = project::load_project(&path)?;
        Ok(Some(OpenedProject {
            file_name: file_name(&path),
            project,
        }))
    })
    .await
    .map_err(|_| "error.worker")?
}

/// Saves the form as a project. The addresses and accepted warnings are checked
/// before the dialog opens, so a saved project always runs. The dialog asks before
/// replacing a file, and the confirmed file is replaced in one step. The token field
/// is never read.
#[tauri::command]
async fn save_project(
    window: tauri::WebviewWindow,
    language: Language,
    urls: Vec<String>,
    bearer: bool,
    probe_http3: bool,
    accepted: Vec<AcceptedWarningInput>,
) -> Result<Option<String>, ProjectError> {
    let plan = ScanPlan::new(&urls, bearer)?;
    let accepted = AcceptedWarnings::new(&accepted, plan.addresses())?;
    let project = ScanProject::new(plan, probe_http3, accepted);
    // Too large to open again is refused before the dialog, not after it.
    project::render_project(&project)?;
    tauri::async_runtime::spawn_blocking(move || {
        let path = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title(language.text("project.save"))
            .add_filter(language.text("project.fileType"), &["json"])
            .set_file_name("scan-project.json")
            .blocking_save_file();
        let Some(path) = path else { return Ok(None) };
        let path = path.into_path().map_err(|_| "error.projectPath")?;
        project::save_project(&project, &path, SaveMode::Replace)?;
        Ok(Some(file_name(&path)))
    })
    .await
    .map_err(|_| "error.worker")?
}

/// The project's repository and its support page: the only addresses the window
/// opens in the browser. The window asks for a page by command, never by address,
/// so nothing it shows or receives can choose another one.
const SUPPORT_PAGE: &str = "https://donislawdev.com/support/";

/// Opens the repository in the default browser.
#[tauri::command]
async fn open_source_page() -> Result<(), &'static str> {
    open_in_browser(SOURCE_PAGE).await
}

/// Opens the support page in the default browser.
#[tauri::command]
async fn open_support_page() -> Result<(), &'static str> {
    open_in_browser(SUPPORT_PAGE).await
}

/// When no browser opens, the address comes back, so the window can show it to be
/// opened by hand. Starting a browser can wait on the system, so it runs off the
/// window's thread.
async fn open_in_browser(page: &'static str) -> Result<(), &'static str> {
    tauri::async_runtime::spawn_blocking(move || webbrowser::open(page))
        .await
        .map_err(|_| page)?
        .map_err(|_| page)
}

/// The name of a chosen file, for the status line. Never its folder.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The language chosen in an earlier session, or nothing when there is no usable
/// choice. The window asks before it shows anything, so it opens in that language.
#[tauri::command]
async fn saved_language(app: tauri::AppHandle) -> Option<Language> {
    let folder = app.path().app_config_dir().ok()?;
    tauri::async_runtime::spawn_blocking(move || settings::saved_language(&folder))
        .await
        .ok()
        .flatten()
}

/// Remembers the language chosen in the top bar for the next start, in the app's
/// settings folder.
#[tauri::command]
async fn save_language(app: tauri::AppHandle, language: Language) -> Result<(), &'static str> {
    let folder = app
        .path()
        .app_config_dir()
        .map_err(|_| settings::NOT_SAVED)?;
    tauri::async_runtime::spawn_blocking(move || settings::save_language(&folder, language))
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
            find_pages,
            open_pages_file,
            open_own_paths,
            export_report,
            bug_report,
            open_report,
            compare_report,
            open_project,
            save_project,
            open_source_page,
            open_support_page,
            saved_language,
            save_language,
            launch_view
        ])
        .run(tauri::generate_context!());
    if result.is_err() {
        // Without a console there is nowhere to write, which must not hide the exit code.
        let reason = header_audit::text::english("error.desktopStartup");
        let _ = writeln!(std::io::stderr(), "{reason}");
        std::process::exit(2);
    }
}
