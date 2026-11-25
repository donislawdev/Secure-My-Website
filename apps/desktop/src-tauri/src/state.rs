use header_audit::{
    Report,
    auth::BearerToken,
    comparison::{ReportComparison, compare},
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
    report: Mutex<Option<StoredReport>>,
}

struct StoredReport {
    report: Report,
    token: Option<Arc<BearerToken>>,
    read_only: bool,
}

pub struct ExportSnapshot {
    pub guard: OperationGuard,
    pub report: Report,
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
        *self.0.report.lock().map_err(|_| "error.worker")? = None;
        Ok(guard)
    }

    pub fn complete_audit(
        &self,
        report: &Report,
        token: Option<BearerToken>,
    ) -> Result<(), &'static str> {
        self.complete(report, false, token)
    }

    pub fn begin_import(&self) -> Result<OperationGuard, &'static str> {
        // Preserve the current snapshot until the selected file has been validated.
        self.begin()
    }

    pub fn complete_import(&self, report: &Report) -> Result<(), &'static str> {
        self.complete(report, true, None)
    }

    fn complete(
        &self,
        report: &Report,
        read_only: bool,
        token: Option<BearerToken>,
    ) -> Result<(), &'static str> {
        *self.0.report.lock().map_err(|_| "error.worker")? = Some(StoredReport {
            report: report.clone(),
            token: token.map(Arc::new),
            read_only,
        });
        Ok(())
    }

    pub fn begin_export(&self, include_token: bool) -> Result<ExportSnapshot, &'static str> {
        let guard = self.begin()?;
        let stored = self.0.report.lock().map_err(|_| "error.worker")?;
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
            report: stored.report.clone(),
            token,
        })
    }

    /// The shown result and whether it was opened from a file rather than audited.
    pub fn begin_comparison(&self) -> Result<(OperationGuard, Report, bool), &'static str> {
        let guard = self.begin()?;
        let stored = self.0.report.lock().map_err(|_| "error.worker")?;
        let current = stored.as_ref().ok_or("error.compareSource")?;
        Ok((guard, current.report.clone(), current.read_only))
    }
}

/// An opened report stays first. After an audit the chosen saved report goes first, like a
/// CLI baseline, so a new warning means the same in the app and in the CLI.
pub fn compare_with_shown(
    shown: &Report,
    opened: bool,
    chosen: &Report,
) -> Result<ReportComparison, &'static str> {
    let (first, second) = if opened {
        (shown, chosen)
    } else {
        (chosen, shown)
    };
    compare(first, second).map_err(|e| e.key())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report {
            schema_version: 3,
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

    #[test]
    fn imported_reports_are_read_only_and_cancelled_imports_preserve_the_snapshot() {
        let state = ApplicationState::default();
        assert!(matches!(
            state.begin_comparison(),
            Err("error.compareSource")
        ));
        let audit = state.begin_audit().unwrap();
        state.complete_audit(&report(), None).unwrap();
        assert!(matches!(state.begin_import(), Err("error.busy")));
        drop(audit);
        let open = state.begin_import().unwrap();
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        assert!(matches!(state.begin_export(false), Err("error.busy")));
        assert!(matches!(state.begin_import(), Err("error.busy")));
        drop(open); // Cancelled dialog or rejected file, without a replacement.
        assert!(state.begin_export(false).is_ok());
        // An audit result can be compared too, as the newer side.
        let (comparison, audited, opened) = state.begin_comparison().unwrap();
        assert_eq!(
            (audited.origin.as_str(), opened),
            ("https://example.test", false)
        );
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        drop(comparison);
        let open = state.begin_import().unwrap();
        state.complete_import(&report()).unwrap();
        drop(open);
        let (comparison, first, opened) = state.begin_comparison().unwrap();
        assert_eq!(first.origin, "https://example.test");
        assert!(opened);
        assert!(matches!(state.begin_import(), Err("error.busy")));
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        drop(comparison);
        assert!(matches!(
            state.begin_export(false),
            Err("error.importReadOnly")
        ));
        drop(state.begin_import().unwrap());
        assert!(matches!(
            state.begin_export(false),
            Err("error.importReadOnly")
        ));
        let audit = state.begin_audit().unwrap();
        state.complete_audit(&report(), None).unwrap();
        drop(audit);
        assert!(state.begin_export(false).is_ok());
    }

    #[test]
    fn token_belongs_only_to_the_current_audit_and_explicit_export() {
        let state = ApplicationState::default();
        let mut r = report();
        r.authentication = header_audit::auth::RequestAuthentication::Bearer;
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
        state.complete_audit(&report(), None).unwrap();
        drop(guard);
        assert!(matches!(state.begin_export(true), Err("error.tokenExport")));
    }

    #[test]
    fn export_is_exclusive_and_a_new_failed_audit_cannot_export_the_old_report() {
        let state = ApplicationState::default();
        assert!(matches!(state.begin_export(false), Err("error.noReport")));
        let audit = state.begin_audit().unwrap();
        assert!(matches!(state.begin_export(false), Err("error.busy")));
        state.complete_audit(&report(), None).unwrap();
        drop(audit);
        let export = state.begin_export(false).unwrap();
        assert_eq!(export.report.origin, "https://example.test");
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
        let (warned, passed) = (with(Status::Warning), with(Status::Pass));
        // After an audit that warns, the chosen file is the older side.
        let audit = compare_with_shown(&warned, false, &passed).unwrap();
        assert_eq!(
            (audit.first.origin.as_str(), audit.new_warnings),
            ("https://example.test", 1)
        );
        assert_eq!(audit.changes[0].second.status, Status::Warning);
        // An opened file that warns stays first, so the chosen file adds nothing new.
        let opened = compare_with_shown(&warned, true, &passed).unwrap();
        assert_eq!(opened.new_warnings, 0);
        assert_eq!(opened.changes[0].first.status, Status::Warning);
        let shorter = Report {
            findings: vec![],
            ..report()
        };
        assert!(matches!(
            compare_with_shown(&warned, false, &shorter),
            Err("error.importInvalid")
        ));
    }
}
