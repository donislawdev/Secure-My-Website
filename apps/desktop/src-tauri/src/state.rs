use header_audit::{
    auth::BearerToken,
    comparison::{ScanComparison, compare_scans},
    render::bug_report,
    scan::ScanRun,
    text::Language,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Default)]
pub struct ApplicationState(Arc<Inner>);

#[derive(Default)]
struct Inner {
    busy: AtomicBool,
    /// Set by the window to stop a running scan before its next address.
    stop: AtomicBool,
    scan: Mutex<Option<StoredScan>>,
}

struct StoredScan {
    scan: Arc<ScanRun>,
    token: Option<Arc<BearerToken>>,
    read_only: bool,
}

pub struct ExportSnapshot {
    pub guard: OperationGuard,
    pub scan: Arc<ScanRun>,
    pub token: Option<Arc<BearerToken>>,
}

pub struct OperationGuard(Arc<Inner>);

impl Drop for OperationGuard {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

impl ApplicationState {
    fn begin(&self) -> Result<OperationGuard, &'static str> {
        self.0
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "error.busy")?;
        Ok(OperationGuard(Arc::clone(&self.0)))
    }

    pub fn begin_audit(&self) -> Result<OperationGuard, &'static str> {
        let guard = self.begin()?;
        self.0.stop.store(false, Ordering::Release);
        *self.0.scan.lock().map_err(|_| "error.worker")? = None;
        Ok(guard)
    }

    /// A search for pages holds the window busy like a scan and stops the same way,
    /// but the result on screen stays.
    pub fn begin_search(&self) -> Result<OperationGuard, &'static str> {
        let guard = self.begin()?;
        self.0.stop.store(false, Ordering::Release);
        Ok(guard)
    }

    /// Asks the running scan to stop before its next address, or the running search
    /// for pages at once. The address being checked finishes first.
    pub fn request_stop(&self) {
        self.0.stop.store(true, Ordering::Release);
    }

    pub fn stop_flag(&self) -> &AtomicBool {
        &self.0.stop
    }

    pub fn complete_audit(
        &self,
        scan: &ScanRun,
        token: Option<BearerToken>,
    ) -> Result<(), &'static str> {
        self.complete(scan, false, token)
    }

    pub fn begin_import(&self) -> Result<OperationGuard, &'static str> {
        // Preserve the current snapshot until the selected file has been validated.
        self.begin()
    }

    pub fn complete_import(&self, scan: &ScanRun) -> Result<(), &'static str> {
        self.complete(scan, true, None)
    }

    fn complete(
        &self,
        scan: &ScanRun,
        read_only: bool,
        token: Option<BearerToken>,
    ) -> Result<(), &'static str> {
        *self.0.scan.lock().map_err(|_| "error.worker")? = Some(StoredScan {
            scan: Arc::new(scan.clone()),
            token: token.map(Arc::new),
            read_only,
        });
        Ok(())
    }

    pub fn begin_export(&self, include_token: bool) -> Result<ExportSnapshot, &'static str> {
        let guard = self.begin()?;
        let stored = self.0.scan.lock().map_err(|_| "error.worker")?;
        let stored = stored.as_ref().ok_or("error.noReport")?;
        if stored.read_only {
            return Err("error.importReadOnly");
        }
        let token = if include_token {
            Some(Arc::clone(
                stored.token.as_ref().ok_or("error.tokenExport")?,
            ))
        } else {
            None
        };
        Ok(ExportSnapshot {
            guard,
            scan: Arc::clone(&stored.scan),
            token,
        })
    }

    /// What a check found at one address of the shown result, as a bug report. It only
    /// reads the result, so nothing has to wait for it.
    pub fn bug_report(
        &self,
        entry: usize,
        check: &str,
        language: Language,
    ) -> Result<String, &'static str> {
        let stored = self.0.scan.lock().map_err(|_| "error.worker")?;
        let shown = stored.as_ref().ok_or("error.bugReport")?;
        bug_report::for_address(&shown.scan, entry, check, shown.read_only, language)
            .ok_or("error.bugReport")
    }

    /// The shown result and whether it was opened from a file rather than audited.
    pub fn begin_comparison(&self) -> Result<(OperationGuard, Arc<ScanRun>, bool), &'static str> {
        let guard = self.begin()?;
        let stored = self.0.scan.lock().map_err(|_| "error.worker")?;
        let current = stored.as_ref().ok_or("error.compareSource")?;
        Ok((guard, Arc::clone(&current.scan), current.read_only))
    }
}

/// An opened report stays first. After an audit the chosen saved report goes first, like a
/// CLI baseline, so a new warning means the same in the app and in the CLI.
pub fn compare_with_shown(
    shown: &ScanRun,
    opened: bool,
    chosen: &ScanRun,
) -> Result<ScanComparison, &'static str> {
    let (first, second) = if opened {
        (shown, chosen)
    } else {
        (chosen, shown)
    };
    compare_scans(first, second).map_err(|e| e.key())
}

#[cfg(test)]
mod tests {
    use super::*;
    use header_audit::Report;

    fn report() -> Report {
        Report {
            settings: Default::default(),
            http_version: None,
            http3_probe: header_audit::protocol::Http3Probe::NotTested,
            authentication: header_audit::auth::RequestAuthentication::None,
            origin: "https://example.test".into(),
            http_status: 200,
            redirects_followed: 0,
            redirect_stopped: false,
            header_count: 0,
            elapsed_ms: 1,
            findings: vec![],
        }
    }

    fn scan() -> ScanRun {
        scan_of(report())
    }

    fn scan_of(report: Report) -> ScanRun {
        ScanRun::single(format!("{}/", report.origin), report)
    }

    fn origin(scan: &ScanRun) -> &str {
        &scan.entries[0].report().unwrap().origin
    }

    #[test]
    fn a_new_audit_clears_a_stop_request_left_by_the_previous_one() {
        let state = ApplicationState::default();
        state.request_stop();
        assert!(state.stop_flag().load(Ordering::Acquire));
        let audit = state.begin_audit().unwrap();
        assert!(!state.stop_flag().load(Ordering::Acquire));
        // Stopping is allowed while the audit holds the window busy.
        state.request_stop();
        assert!(state.stop_flag().load(Ordering::Acquire));
        drop(audit);
    }

    #[test]
    fn a_bug_report_is_written_about_the_shown_result_only() {
        let state = ApplicationState::default();
        let write = |entry, check| state.bug_report(entry, check, Language::En);
        assert_eq!(write(0, "framing"), Err("error.bugReport"), "no result");
        let mut report = report();
        report.findings = vec![header_audit::Finding {
            id: "framing",
            status: header_audit::Status::Warning,
            title_key: "check.framing",
            detail_key: "detail.framingMissing",
            guidance_key: "guidance.framing",
        }];
        state
            .complete_audit(&scan_of(report.clone()), None)
            .unwrap();
        let live = write(0, "framing").unwrap();
        assert!(live.contains("https://example.test/") && !live.contains("saved report"));
        assert_eq!(write(1, "framing"), Err("error.bugReport"));
        assert_eq!(write(0, "csp"), Err("error.bugReport"));
        // An opened report cannot be saved again, but its problems can be reported.
        state.complete_import(&scan_of(report)).unwrap();
        assert!(write(0, "framing").unwrap().contains("from a saved report"));
        let audit = state.begin_audit().unwrap();
        assert_eq!(write(0, "framing"), Err("error.bugReport"), "a new scan");
        drop(audit);
    }

    #[test]
    fn a_search_for_pages_keeps_the_result_and_clears_an_old_stop_request() {
        let state = ApplicationState::default();
        let audit = state.begin_audit().unwrap();
        state.complete_audit(&scan(), None).unwrap();
        drop(audit);
        state.request_stop();
        let search = state.begin_search().unwrap();
        assert!(!state.stop_flag().load(Ordering::Acquire));
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        assert!(matches!(state.begin_search(), Err("error.busy")));
        drop(search);
        assert!(state.begin_export(false).is_ok());
    }

    #[test]
    fn a_cancelled_import_preserves_the_snapshot() {
        let state = ApplicationState::default();
        let audit = state.begin_audit().unwrap();
        state.complete_audit(&scan(), None).unwrap();
        assert!(matches!(state.begin_import(), Err("error.busy")));
        drop(audit);
        let open = state.begin_import().unwrap();
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        assert!(matches!(state.begin_export(false), Err("error.busy")));
        assert!(matches!(state.begin_import(), Err("error.busy")));
        drop(open); // Cancelled dialog or rejected file, without a replacement.
        assert!(state.begin_export(false).is_ok());
    }

    #[test]
    fn a_comparison_takes_an_audit_or_an_opened_report_and_blocks_other_work() {
        let state = ApplicationState::default();
        assert!(matches!(
            state.begin_comparison(),
            Err("error.compareSource")
        ));
        drop(state.begin_audit().unwrap());
        state.complete_audit(&scan(), None).unwrap();
        // An audit result can be compared too, as the newer side.
        let (comparison, audited, opened) = state.begin_comparison().unwrap();
        assert_eq!((origin(&audited), opened), ("https://example.test", false));
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        drop(comparison);
        let open = state.begin_import().unwrap();
        state.complete_import(&scan()).unwrap();
        drop(open);
        let (comparison, first, opened) = state.begin_comparison().unwrap();
        assert_eq!((origin(&first), opened), ("https://example.test", true));
        assert!(matches!(state.begin_import(), Err("error.busy")));
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        drop(comparison);
    }

    #[test]
    fn an_imported_report_is_read_only_until_the_next_audit() {
        let state = ApplicationState::default();
        let open = state.begin_import().unwrap();
        state.complete_import(&scan()).unwrap();
        drop(open);
        let refused = |state: &ApplicationState| {
            matches!(state.begin_export(false), Err("error.importReadOnly"))
        };
        assert!(refused(&state));
        // A cancelled second import changes nothing.
        drop(state.begin_import().unwrap());
        assert!(refused(&state));
        let audit = state.begin_audit().unwrap();
        state.complete_audit(&scan(), None).unwrap();
        drop(audit);
        assert!(state.begin_export(false).is_ok());
    }

    #[test]
    fn token_belongs_only_to_the_current_audit_and_explicit_export() {
        let state = ApplicationState::default();
        let mut r = report();
        r.authentication = header_audit::auth::RequestAuthentication::Bearer;
        let r = scan_of(r);
        let guard = state.begin_audit().unwrap();
        state
            .complete_audit(&r, Some(BearerToken::new("test-only".into()).unwrap()))
            .unwrap();
        drop(guard);
        assert!(state.begin_export(true).unwrap().token.is_some());
        assert!(state.begin_export(false).unwrap().token.is_none());
        let guard = state.begin_import().unwrap();
        state.complete_import(&r).unwrap();
        drop(guard);
        assert!(matches!(
            state.begin_export(true),
            Err("error.importReadOnly")
        ));
        let guard = state.begin_audit().unwrap();
        state.complete_audit(&scan(), None).unwrap();
        drop(guard);
        assert!(matches!(state.begin_export(true), Err("error.tokenExport")));
    }

    #[test]
    fn export_is_exclusive_and_a_new_failed_audit_cannot_export_the_old_report() {
        let state = ApplicationState::default();
        assert!(matches!(state.begin_export(false), Err("error.noReport")));
        let audit = state.begin_audit().unwrap();
        assert!(matches!(state.begin_export(false), Err("error.busy")));
        state.complete_audit(&scan(), None).unwrap();
        drop(audit);
        let export = state.begin_export(false).unwrap();
        assert_eq!(origin(&export.scan), "https://example.test");
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        drop(export);
        // Cancelling export preserves the report, but starting another audit clears it.
        assert!(state.begin_export(false).is_ok());
        drop(state.begin_audit().unwrap());
        assert!(matches!(state.begin_export(false), Err("error.noReport")));
        assert!(state.begin_audit().is_ok());
    }

    #[test]
    fn a_saved_report_is_the_baseline_for_an_audit_but_not_for_an_opened_file() {
        use header_audit::{Finding, Status};
        let with = |status| Report {
            findings: vec![Finding {
                id: "csp",
                status,
                title_key: "check.csp",
                detail_key: "detail.cspMissing",
                guidance_key: "guidance.csp",
            }],
            ..report()
        };
        let (warned, passed) = (scan_of(with(Status::Warning)), scan_of(with(Status::Pass)));
        let changes = |result: &ScanComparison| {
            let reports = result.entries[0].reports.as_ref().unwrap();
            (
                reports.changes[0].first.status,
                reports.changes[0].second.status,
            )
        };
        // After an audit that warns, the chosen file is the older side.
        let audit = compare_with_shown(&warned, false, &passed).unwrap();
        assert_eq!(audit.new_warnings, 1);
        assert_eq!(changes(&audit), (Status::Pass, Status::Warning));
        // An opened file that warns stays first, so the chosen file adds nothing new.
        let opened = compare_with_shown(&warned, true, &passed).unwrap();
        assert_eq!(opened.new_warnings, 0);
        assert_eq!(changes(&opened), (Status::Warning, Status::Pass));
        let shorter = scan_of(Report {
            findings: vec![],
            ..report()
        });
        assert!(matches!(
            compare_with_shown(&warned, false, &shorter),
            Err("error.importInvalid")
        ));
    }
}
