use header_audit::Report;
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
    read_only: bool,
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

    pub fn complete_audit(&self, report: &Report) -> Result<(), &'static str> {
        self.complete(report, false)
    }

    pub fn begin_import(&self) -> Result<OperationGuard, &'static str> {
        // Preserve the current snapshot until the selected file has been validated.
        self.begin()
    }

    pub fn complete_import(&self, report: &Report) -> Result<(), &'static str> {
        self.complete(report, true)
    }

    fn complete(&self, report: &Report, read_only: bool) -> Result<(), &'static str> {
        *self.0.report.lock().map_err(|_| "error.worker")? = Some(StoredReport {
            report: report.clone(),
            read_only,
        });
        Ok(())
    }

    pub fn begin_export(&self) -> Result<(OperationGuard, Report), &'static str> {
        let guard = self.begin()?;
        let stored = self.0.report.lock().map_err(|_| "error.worker")?;
        let stored = stored.as_ref().ok_or("error.noReport")?;
        if stored.read_only {
            return Err("error.importReadOnly");
        }
        Ok((guard, stored.report.clone()))
    }

    pub fn begin_comparison(&self) -> Result<(OperationGuard, Report), &'static str> {
        let guard = self.begin()?;
        let stored = self.0.report.lock().map_err(|_| "error.worker")?;
        let first = stored
            .as_ref()
            .filter(|value| value.read_only)
            .ok_or("error.compareSource")?;
        Ok((guard, first.report.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report {
            schema_version: 3,
            http_version: None,
            http3_probe: None,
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
        state.complete_audit(&report()).unwrap();
        assert!(matches!(state.begin_import(), Err("error.busy")));
        drop(audit);
        let open = state.begin_import().unwrap();
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        assert!(matches!(state.begin_export(), Err("error.busy")));
        assert!(matches!(state.begin_import(), Err("error.busy")));
        drop(open); // Cancelled dialog or rejected file, without a replacement.
        assert!(state.begin_export().is_ok());
        assert!(matches!(
            state.begin_comparison(),
            Err("error.compareSource")
        ));
        let open = state.begin_import().unwrap();
        state.complete_import(&report()).unwrap();
        drop(open);
        let (comparison, first) = state.begin_comparison().unwrap();
        assert_eq!(first.origin, "https://example.test");
        assert!(matches!(state.begin_import(), Err("error.busy")));
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        drop(comparison);
        assert!(matches!(state.begin_export(), Err("error.importReadOnly")));
        drop(state.begin_import().unwrap());
        assert!(matches!(state.begin_export(), Err("error.importReadOnly")));
        let audit = state.begin_audit().unwrap();
        state.complete_audit(&report()).unwrap();
        drop(audit);
        assert!(state.begin_export().is_ok());
    }

    #[test]
    fn export_is_exclusive_and_a_new_failed_audit_cannot_export_the_old_report() {
        let state = ApplicationState::default();
        assert!(matches!(state.begin_export(), Err("error.noReport")));
        let audit = state.begin_audit().unwrap();
        assert!(matches!(state.begin_export(), Err("error.busy")));
        state.complete_audit(&report()).unwrap();
        drop(audit);
        let (export, snapshot) = state.begin_export().unwrap();
        assert_eq!(snapshot.origin, "https://example.test");
        assert!(matches!(state.begin_audit(), Err("error.busy")));
        drop(export);
        // Cancelling export preserves the report, but starting another audit clears it.
        assert!(state.begin_export().is_ok());
        drop(state.begin_audit().unwrap());
        assert!(matches!(state.begin_export(), Err("error.noReport")));
        assert!(state.begin_audit().is_ok());
    }
}
