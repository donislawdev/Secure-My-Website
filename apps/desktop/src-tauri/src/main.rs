#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tauri::State;

struct ScanGate(Arc<AtomicBool>);
struct BusyGuard(Arc<AtomicBool>);
impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[tauri::command]
async fn audit_url(
    url: String,
    state: State<'_, ScanGate>,
) -> Result<header_audit::Report, String> {
    if state
        .inner()
        .0
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("error.busy".into());
    }
    let guard = BusyGuard(Arc::clone(&state.inner().0));
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        header_audit::audit(&url).map_err(|e| e.key().to_owned())
    })
    .await
    .map_err(|_| "error.worker".to_owned())?
}

fn main() {
    let result = tauri::Builder::default()
        .manage(ScanGate(Arc::new(AtomicBool::new(false))))
        .invoke_handler(tauri::generate_handler![audit_url])
        .run(tauri::generate_context!());
    if result.is_err() {
        eprintln!("{}", header_audit::text::english("error.desktopStartup"));
        std::process::exit(2);
    }
}
