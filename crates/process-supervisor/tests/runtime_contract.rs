#![cfg(feature = "test-support")]
#![forbid(unsafe_code)]

use process_supervisor::runtime::{
    ProcessRuntime, RunObservation, RuntimeJoin, RuntimeMonitor, RuntimePhase, RuntimeSnapshot,
    RuntimeStartError, SlotPhase, StopRequest,
};
use process_supervisor::{InputStart, ProcessExchange, ProcessLaunch, ProcessLimits, ProcessStop};
use std::ffi::OsStr;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

macro_rules! assert_not_impl {
    ($type:ty, $bound:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            struct Implemented;
            impl<T: ?Sized + $bound> AmbiguousIfImplemented<Implemented> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::check;
        };
    };
}
assert_not_impl!(ProcessRuntime, core::fmt::Debug);
assert_not_impl!(ProcessRuntime, core::fmt::Display);
assert_not_impl!(RuntimeMonitor, core::fmt::Debug);
assert_not_impl!(RuntimeMonitor, core::fmt::Display);
assert_not_impl!(process_supervisor::runtime::RunTicket, core::fmt::Debug);
assert_not_impl!(process_supervisor::runtime::RunTicket, core::fmt::Display);

struct NativeGuard {
    owner: Option<Arc<ProcessRuntime>>,
    monitor: RuntimeMonitor,
}
impl NativeGuard {
    fn new() -> Self {
        let owner = Arc::new(ProcessRuntime::new().expect("test runtime thread"));
        let monitor = owner.monitor();
        let guard = Self {
            owner: Some(owner),
            monitor,
        };
        wait(&guard.monitor, |s| s.runtime == RuntimePhase::Open);
        guard
    }
    fn owner(&self) -> &Arc<ProcessRuntime> {
        self.owner.as_ref().unwrap()
    }
}
impl Drop for NativeGuard {
    fn drop(&mut self) {
        self.owner.take();
        let until = Instant::now() + Duration::from_secs(5);
        while self.monitor.try_join() == Ok(RuntimeJoin::Pending) && Instant::now() < until {
            thread::sleep(Duration::from_millis(1));
        }
        let joined = self.monitor.try_join() == Ok(RuntimeJoin::Joined);
        if thread::panicking() {
            if !joined {
                eprintln!("Controlled native runtime cleanup was not confirmed");
            }
        } else {
            assert!(
                joined,
                "controlled runtime must finish before leaving the test"
            );
        }
    }
}
fn plan(mode: &str) -> ProcessLaunch {
    let path = Path::new(env!("CARGO_BIN_EXE_supervision-fixture"));
    let mut plan =
        ProcessLaunch::new(path, path.parent().unwrap()).unwrap_or_else(|_| panic!("test launch"));
    plan.argument(OsStr::new(mode)).unwrap();
    plan
}
fn limits() -> ProcessLimits {
    ProcessLimits {
        execution_timeout: Duration::from_secs(5),
        cleanup_timeout: Duration::from_secs(2),
        stdout_bytes: 4096,
        stderr_bytes: 4096,
    }
}
fn exchange<'a>(input: &'a [u8], stdout: &'a [u8]) -> ProcessExchange<'a> {
    ProcessExchange {
        input,
        expected_stdout: stdout,
        diagnostic_witness: None,
        input_start: InputStart::Immediate,
    }
}
fn wait(monitor: &RuntimeMonitor, predicate: impl Fn(RuntimeSnapshot) -> bool) -> RuntimeSnapshot {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = monitor.snapshot().expect("test control available");
        if predicate(snapshot) {
            return snapshot;
        }
        assert!(
            Instant::now() < until,
            "native runtime did not reach its expected state: {snapshot:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}
fn ready(monitor: &RuntimeMonitor) {
    wait(
        monitor,
        |s| matches!(s.observation, Some(RunObservation::Running(report)) if report.stdout.observed_bytes == 6),
    );
}

#[test]
fn finite_exchange_reuses_only_a_finished_slot_and_stale_stop_cannot_touch_it() {
    let guard = NativeGuard::new();
    let first = guard
        .owner()
        .try_start(
            plan("request-first"),
            limits(),
            ProcessExchange {
                input: b"ping\0",
                expected_stdout: b"ready\n",
                diagnostic_witness: Some(b"OK 1\n"),
                input_start: InputStart::AfterExpectedStdout,
            },
        )
        .unwrap();
    let finished = wait(&guard.monitor, |s| s.slot == SlotPhase::Finished);
    assert!(
        matches!(finished.observation, Some(RunObservation::Settled(report)) if report.is_success())
    );
    assert_eq!(finished.runtime, RuntimePhase::Open);
    assert_eq!(first.request_stop().unwrap(), StopRequest::Finished);
    assert_eq!(guard.monitor.snapshot().unwrap(), finished);
    let second = guard
        .owner()
        .try_start(plan("empty"), limits(), exchange(b"", b""))
        .unwrap();
    assert_eq!(second.generation(), first.generation() + 1);
    assert_eq!(first.request_stop().unwrap(), StopRequest::Stale);
    let finished = wait(&guard.monitor, |s| s.slot == SlotPhase::Finished);
    assert!(
        matches!(finished.observation, Some(RunObservation::Settled(report)) if report.is_success())
    );
}

#[test]
fn stop_from_client_interrupts_the_active_worker_without_a_data_queue() {
    let guard = NativeGuard::new();
    let ticket = guard
        .owner()
        .try_start(plan("blocked"), limits(), exchange(b"", b"ready\n"))
        .unwrap();
    ready(&guard.monitor);
    assert_eq!(ticket.request_stop().unwrap(), StopRequest::Requested);
    let finished = wait(&guard.monitor, |s| s.slot == SlotPhase::Finished);
    assert!(
        matches!(finished.observation, Some(RunObservation::Settled(report))
        if report.is_settled() && report.first_stop == Some(ProcessStop::Cancelled) && !report.is_success())
    );
    assert_eq!(finished.runtime, RuntimePhase::Open);
}

#[test]
fn shutdown_closes_admission_and_waits_for_native_cleanup() {
    let guard = NativeGuard::new();
    let _ticket = guard
        .owner()
        .try_start(plan("blocked"), limits(), exchange(b"", b"ready\n"))
        .unwrap();
    ready(&guard.monitor);
    guard.owner().request_shutdown();
    guard.owner().request_shutdown();
    assert!(matches!(
        guard
            .owner()
            .try_start(plan("empty"), limits(), exchange(b"", b"")),
        Err(RuntimeStartError::Closing)
    ));
    let closed = wait(&guard.monitor, |s| s.runtime == RuntimePhase::Closed);
    assert!(
        matches!(closed.observation, Some(RunObservation::Settled(report)) if report.is_settled())
    );
}

#[test]
fn dropping_client_retains_cleanup_and_observation_for_the_monitor() {
    let mut guard = NativeGuard::new();
    let _ticket = guard
        .owner()
        .try_start(plan("blocked"), limits(), exchange(b"", b"ready\n"))
        .unwrap();
    ready(&guard.monitor);
    drop(guard.owner.take());
    let closed = wait(&guard.monitor, |s| s.runtime == RuntimePhase::Closed);
    assert!(
        matches!(closed.observation, Some(RunObservation::Settled(report)) if report.is_settled())
    );
}

#[test]
fn concurrent_starts_admit_exactly_one_request() {
    let guard = NativeGuard::new();
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let owner = guard.owner().clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                owner.try_start(plan("blocked"), limits(), exchange(b"", b"ready\n"))
            })
        })
        .collect();
    let mut admitted = Vec::new();
    for worker in workers {
        match worker.join().unwrap() {
            Ok(ticket) => admitted.push(ticket),
            Err(error) => assert_eq!(error, RuntimeStartError::Busy),
        }
    }
    assert_eq!(admitted.len(), 1);
    ready(&guard.monitor);
    assert_eq!(admitted[0].request_stop().unwrap(), StopRequest::Requested);
    wait(&guard.monitor, |s| s.slot == SlotPhase::Finished);
}

#[test]
fn idle_shutdown_does_not_fabricate_a_process_result() {
    let guard = NativeGuard::new();
    guard.owner().request_shutdown();
    let closed = wait(&guard.monitor, |s| s.runtime == RuntimePhase::Closed);
    assert_eq!(closed.slot, SlotPhase::Empty);
    assert_eq!(closed.generation, 0);
    assert_eq!(closed.observation, None);
}
