use super::*;
use crate::{ChannelEnd, ProcessExit, ProcessStop};
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

struct Fixture {
    released: AtomicBool,
    launches: AtomicUsize,
    drops: AtomicUsize,
    polls: AtomicUsize,
    stops: AtomicUsize,
    wake: Mutex<Option<Waker>>,
}
impl Fixture {
    fn release(&self) {
        self.released.store(true, Ordering::Release);
        if let Some(wake) = self.wake.lock().unwrap().as_ref() {
            wake.wake_by_ref();
        }
    }
}
struct ReleaseGuard(Arc<Fixture>);
impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}
struct ControlledFactory {
    fixture: Arc<Fixture>,
    fail: bool,
}
struct ControlledDriver {
    fixture: Arc<Fixture>,
}
impl Factory for ControlledFactory {
    type Driver = ControlledDriver;
    fn launch(&mut self, _: Request) -> Result<Self::Driver, ProcessStartError> {
        self.fixture.launches.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(ProcessStartError::SpawnFailed)
        } else {
            Ok(ControlledDriver {
                fixture: self.fixture.clone(),
            })
        }
    }
}
impl Drop for ControlledDriver {
    fn drop(&mut self) {
        self.fixture.drops.fetch_add(1, Ordering::SeqCst);
    }
}
impl OwnedDriver for ControlledDriver {
    fn stop(&mut self) {
        self.fixture.stops.fetch_add(1, Ordering::SeqCst);
    }
    fn snapshot(&self) -> ProcessReport {
        let mut report = ProcessReport::initial();
        report.first_stop = Some(ProcessStop::Deadline);
        if self.fixture.released.load(Ordering::Acquire) {
            report.exit = Some(ProcessExit::Success);
            report.stdin_closed = true;
            report.flush_confirmed = true;
            report.input_complete = true;
            report.stdout.end = ChannelEnd::Eof;
            report.stderr.end = ChannelEnd::Eof;
            report.stdout_matches = true;
        }
        report
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<DriveResult> {
        *self.fixture.wake.lock().unwrap() = Some(cx.waker().clone());
        let count = self.fixture.polls.fetch_add(1, Ordering::SeqCst) + 1;
        assert!(count <= 8, "unconfirmed cleanup must await a new wake");
        let report = self.snapshot();
        Poll::Ready(if self.fixture.released.load(Ordering::Acquire) {
            DriveResult::Settled(report)
        } else {
            DriveResult::Unconfirmed(report)
        })
    }
}
fn fixture() -> Arc<Fixture> {
    Arc::new(Fixture {
        released: AtomicBool::new(false),
        launches: AtomicUsize::new(0),
        drops: AtomicUsize::new(0),
        polls: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
        wake: Mutex::new(None),
    })
}
fn launch() -> ProcessLaunch {
    let path = std::env::current_exe().unwrap();
    ProcessLaunch::new(&path, path.parent().unwrap()).unwrap_or_else(|_| panic!("test launch"))
}
fn limits() -> ProcessLimits {
    ProcessLimits {
        execution_timeout: Duration::from_secs(2),
        cleanup_timeout: Duration::from_secs(2),
        stdout_bytes: 0,
        stderr_bytes: 0,
    }
}
fn exchange() -> ProcessExchange<'static> {
    ProcessExchange {
        input: b"",
        expected_stdout: b"",
        diagnostic_witness: None,
        input_start: InputStart::Immediate,
    }
}
fn wait(monitor: &RuntimeMonitor, predicate: impl Fn(RuntimeSnapshot) -> bool) -> RuntimeSnapshot {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = monitor.snapshot().expect("control available");
        if predicate(snapshot) {
            return snapshot;
        }
        assert!(
            Instant::now() < until,
            "controlled runtime did not reach its expected state: {snapshot:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}
fn join(monitor: &RuntimeMonitor) {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let state = monitor.try_join().unwrap();
        if state == RuntimeJoin::Joined {
            return;
        }
        assert_eq!(state, RuntimeJoin::Pending);
        assert!(Instant::now() < until, "controlled worker did not finish");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn unconfirmed_cleanup_blocks_replacement_and_retains_runtime_until_late_settlement() {
    let fixture = fixture();
    let _release = ReleaseGuard(fixture.clone());
    let owner = ProcessRuntime::with_factory(ControlledFactory {
        fixture: fixture.clone(),
        fail: false,
    })
    .unwrap();
    let monitor = owner.monitor();
    wait(&monitor, |s| s.runtime == RuntimePhase::Open);
    let ticket = owner.try_start(launch(), limits(), exchange()).unwrap();
    let unknown = wait(&monitor, |s| {
        matches!(s.observation, Some(RunObservation::Unconfirmed(_)))
    });
    assert!(unknown.quarantine_latched);
    assert!(matches!(
        unknown.observation,
        Some(RunObservation::Unconfirmed(_))
    ));
    assert!(matches!(
        owner.try_start(launch(), limits(), exchange()),
        Err(RuntimeStartError::Closing)
    ));
    assert_eq!(unknown.slot, SlotPhase::Quarantined);
    assert_eq!(fixture.launches.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.drops.load(Ordering::SeqCst), 0);
    assert_eq!(monitor.try_join().unwrap(), RuntimeJoin::Pending);
    assert_eq!(ticket.request_stop().unwrap(), StopRequest::Requested);
    for _ in 0..1000 {
        assert_eq!(
            ticket.request_stop().unwrap(),
            StopRequest::AlreadyRequested
        );
    }
    owner.request_shutdown();
    assert_eq!(fixture.drops.load(Ordering::SeqCst), 0);
    fixture.release();
    let finished = wait(&monitor, |s| s.runtime == RuntimePhase::Closed);
    assert!(finished.quarantine_latched);
    assert!(matches!(
        finished.observation,
        Some(RunObservation::Settled(_))
    ));
    assert_eq!(fixture.drops.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.stops.load(Ordering::SeqCst), 1);
    assert!(matches!(
        owner.try_start(launch(), limits(), exchange()),
        Err(RuntimeStartError::Closing)
    ));
    join(&monitor);
}

#[test]
fn dropping_client_does_not_drop_quarantined_process() {
    let fixture = fixture();
    let _release = ReleaseGuard(fixture.clone());
    let owner = ProcessRuntime::with_factory(ControlledFactory {
        fixture: fixture.clone(),
        fail: false,
    })
    .unwrap();
    let monitor = owner.monitor();
    wait(&monitor, |s| s.runtime == RuntimePhase::Open);
    let _ticket = owner.try_start(launch(), limits(), exchange()).unwrap();
    wait(&monitor, |s| s.slot == SlotPhase::Quarantined);
    drop(owner);
    assert_eq!(fixture.drops.load(Ordering::SeqCst), 0);
    assert_eq!(monitor.try_join().unwrap(), RuntimeJoin::Pending);
    fixture.release();
    wait(&monitor, |s| s.runtime == RuntimePhase::Closed);
    join(&monitor);
}

#[test]
fn generation_exhaustion_closes_admission_without_wrapping_or_launching() {
    let fixture = fixture();
    let _release = ReleaseGuard(fixture.clone());
    let owner = ProcessRuntime::with_factory(ControlledFactory {
        fixture: fixture.clone(),
        fail: false,
    })
    .unwrap();
    let monitor = owner.monitor();
    wait(&monitor, |s| s.runtime == RuntimePhase::Open);
    owner.shared.control().unwrap().snapshot.generation = u64::MAX;
    assert!(matches!(
        owner.try_start(launch(), limits(), exchange()),
        Err(RuntimeStartError::GenerationExhausted)
    ));
    assert_eq!(monitor.snapshot().unwrap().generation, u64::MAX);
    assert_eq!(fixture.launches.load(Ordering::SeqCst), 0);
    wait(&monitor, |s| s.runtime == RuntimePhase::Closed);
    join(&monitor);
}

#[test]
fn startup_failure_is_not_confirmed_process_cleanup_or_reusable_admission() {
    let fixture = fixture();
    let _release = ReleaseGuard(fixture.clone());
    let owner = ProcessRuntime::with_factory(ControlledFactory {
        fixture: fixture.clone(),
        fail: true,
    })
    .unwrap();
    let monitor = owner.monitor();
    wait(&monitor, |s| s.runtime == RuntimePhase::Open);
    let _ticket = owner.try_start(launch(), limits(), exchange()).unwrap();
    let closed = wait(&monitor, |s| s.runtime == RuntimePhase::Closed);
    assert_eq!(
        closed.observation,
        Some(RunObservation::StartFailed(ProcessStartError::SpawnFailed))
    );
    assert!(matches!(
        owner.try_start(launch(), limits(), exchange()),
        Err(RuntimeStartError::Closing)
    ));
    assert_eq!(fixture.drops.load(Ordering::SeqCst), 0);
    join(&monitor);
}

#[test]
fn poisoned_control_fails_closed_instead_of_fabricating_a_result() {
    let fixture = fixture();
    let _release = ReleaseGuard(fixture.clone());
    let owner = ProcessRuntime::with_factory(ControlledFactory {
        fixture: fixture.clone(),
        fail: false,
    })
    .unwrap();
    let monitor = owner.monitor();
    wait(&monitor, |s| s.runtime == RuntimePhase::Open);
    let shared = owner.shared.clone();
    let poison = thread::spawn(move || {
        let _lock = shared.control.lock().unwrap();
        panic!("controlled poison");
    });
    assert!(poison.join().is_err());
    assert!(matches!(
        owner.try_start(launch(), limits(), exchange()),
        Err(RuntimeStartError::ControlUnavailable)
    ));
    assert_eq!(monitor.snapshot(), Err(RuntimeControlError::Unavailable));
    join(&monitor);
}

#[test]
fn launch_validation_precedes_reservation() {
    let fixture = fixture();
    let _release = ReleaseGuard(fixture.clone());
    let owner = ProcessRuntime::with_factory(ControlledFactory {
        fixture: fixture.clone(),
        fail: false,
    })
    .unwrap();
    let monitor = owner.monitor();
    wait(&monitor, |s| s.runtime == RuntimePhase::Open);
    let invalid = ProcessExchange {
        input: &[0; 8193],
        ..exchange()
    };
    assert!(matches!(
        owner.try_start(launch(), limits(), invalid),
        Err(RuntimeStartError::InvalidExchange(
            ProcessStartError::ExchangeTooLarge
        ))
    ));
    assert_eq!(monitor.snapshot().unwrap().generation, 0);
    assert_eq!(fixture.launches.load(Ordering::SeqCst), 0);
    owner.request_shutdown();
    wait(&monitor, |s| s.runtime == RuntimePhase::Closed);
    join(&monitor);
}

struct PanicFactory;
impl Factory for PanicFactory {
    type Driver = ControlledDriver;
    fn launch(&mut self, _: Request) -> Result<Self::Driver, ProcessStartError> {
        panic!("controlled factory failure before creating a child")
    }
}

#[test]
fn worker_failure_closes_admission_without_a_fabricated_cleanup_result() {
    let owner = ProcessRuntime::with_factory(PanicFactory).unwrap();
    let monitor = owner.monitor();
    wait(&monitor, |s| s.runtime == RuntimePhase::Open);
    let _ticket = owner.try_start(launch(), limits(), exchange()).unwrap();
    let failed = wait(&monitor, |s| s.runtime == RuntimePhase::Failed);
    assert_eq!(failed.observation, None);
    assert!(matches!(
        owner.try_start(launch(), limits(), exchange()),
        Err(RuntimeStartError::Closing)
    ));
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let result = monitor.try_join().unwrap();
        if result == RuntimeJoin::Failed {
            break;
        }
        assert_eq!(result, RuntimeJoin::Pending);
        assert!(
            Instant::now() < until,
            "controlled failed worker did not finish"
        );
        thread::sleep(Duration::from_millis(1));
    }
}
