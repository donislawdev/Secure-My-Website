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
    report: Mutex<Option<Report>>,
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
        *self.0.report.lock().map_err(|_| "error.worker")? = Some(report.clone());
        Ok(())
    }

    pub fn begin_export(&self) -> Result<(OperationGuard, Report), &'static str> {
        let guard = self.begin()?;
        let report = self
            .0
            .report
            .lock()
            .map_err(|_| "error.worker")?
            .clone()
            .ok_or("error.noReport")?;
        Ok((guard, report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report {
            schema_version: 2,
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
