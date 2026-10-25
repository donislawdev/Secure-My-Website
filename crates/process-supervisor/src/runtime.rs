//! One process slot on a dedicated runtime owner, with separate bounded control.

use crate::{
    DriveResult, InputStart, ProcessExchange, ProcessLaunch, ProcessLimits, ProcessReport,
    ProcessStartError, SupervisedProcess, validate_exchange,
};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimePhase {
    Initializing,
    Open,
    Closing,
    Closed,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotPhase {
    Empty,
    Reserved,
    Starting,
    Running,
    Stopping,
    Quarantined,
    Finished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunObservation {
    CancelledBeforeSpawn,
    StartFailed(ProcessStartError),
    Running(ProcessReport),
    Unconfirmed(ProcessReport),
    Settled(ProcessReport),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeSnapshot {
    pub runtime: RuntimePhase,
    pub slot: SlotPhase,
    pub generation: u64,
    pub observation: Option<RunObservation>,
    pub quarantine_latched: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeStartError {
    ThreadUnavailable,
    NotReady,
    Busy,
    Closing,
    GenerationExhausted,
    InvalidExchange(ProcessStartError),
    ControlUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopRequest {
    Requested,
    AlreadyRequested,
    Finished,
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeControlError {
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeJoin {
    Pending,
    Joined,
    Failed,
}

struct Request {
    generation: u64,
    launch: ProcessLaunch,
    limits: ProcessLimits,
    input: Box<[u8]>,
    stdout: Box<[u8]>,
    witness: Option<Box<[u8]>>,
    input_start: InputStart,
}

struct Control {
    snapshot: RuntimeSnapshot,
    pending: Option<Request>,
}

struct JoinState {
    handle: Option<JoinHandle<()>>,
    result: RuntimeJoin,
}

struct Shared {
    control: Mutex<Control>,
    ready: Condvar,
    closing: AtomicBool,
    stop: AtomicBool,
    wake: Mutex<Option<Waker>>,
    join: Mutex<JoinState>,
}

impl Shared {
    fn control(&self) -> Result<MutexGuard<'_, Control>, RuntimeControlError> {
        self.control.lock().map_err(|_| {
            let first = !self.closing.swap(true, Ordering::AcqRel);
            self.stop.store(true, Ordering::Release);
            self.ready.notify_all();
            if first {
                self.wake_active();
            }
            RuntimeControlError::Unavailable
        })
    }

    fn wake_active(&self) {
        let wake = self
            .wake
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn shutdown(&self) {
        let first = !self.closing.swap(true, Ordering::AcqRel);
        // Locking the condition prevents a lost notification around idle wait.
        if let Ok(mut control) = self.control()
            && !matches!(
                control.snapshot.runtime,
                RuntimePhase::Closed | RuntimePhase::Failed
            )
        {
            control.snapshot.runtime = RuntimePhase::Closing;
        }
        self.ready.notify_all();
        if first {
            self.wake_active();
        }
    }
}

/// Unique admission owner. Dropping it requests shutdown without joining on UI.
/// The worker retains unfinished process ownership and its runtime independently.
/// The host must remain alive and observe closure/join before exiting. A worker
/// thread cannot protect a child from host exit, abort or an OS-level failure.
pub struct ProcessRuntime {
    shared: Arc<Shared>,
}

/// Bounded metadata and join permission, never the request's raw data.
#[derive(Clone)]
pub struct RuntimeMonitor {
    shared: Arc<Shared>,
}

/// A stop capability scoped to one runtime instance and one generation.
#[derive(Clone)]
pub struct RunTicket {
    shared: Arc<Shared>,
    generation: u64,
}

impl ProcessRuntime {
    pub fn new() -> Result<Self, RuntimeStartError> {
        Self::with_factory(NativeFactory)
    }

    fn with_factory<F: Factory>(factory: F) -> Result<Self, RuntimeStartError> {
        let shared = Arc::new(Shared {
            control: Mutex::new(Control {
                snapshot: RuntimeSnapshot {
                    runtime: RuntimePhase::Initializing,
                    slot: SlotPhase::Empty,
                    generation: 0,
                    observation: None,
                    quarantine_latched: false,
                },
                pending: None,
            }),
            ready: Condvar::new(),
            closing: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            wake: Mutex::new(None),
            join: Mutex::new(JoinState {
                handle: None,
                result: RuntimeJoin::Pending,
            }),
        });
        let worker_shared = shared.clone();
        let handle = thread::Builder::new()
            .name("process-supervisor".into())
            .spawn(move || worker(worker_shared, factory))
            .map_err(|_| RuntimeStartError::ThreadUnavailable)?;
        shared
            .join
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .handle = Some(handle);
        Ok(Self { shared })
    }

    pub fn monitor(&self) -> RuntimeMonitor {
        RuntimeMonitor {
            shared: self.shared.clone(),
        }
    }

    pub fn request_shutdown(&self) {
        self.shared.shutdown();
    }

    /// Reserves before bounded copies. Busy work is rejected, never queued.
    pub fn try_start(
        &self,
        launch: ProcessLaunch,
        limits: ProcessLimits,
        exchange: ProcessExchange<'_>,
    ) -> Result<RunTicket, RuntimeStartError> {
        validate_exchange(limits, &exchange).map_err(RuntimeStartError::InvalidExchange)?;
        let generation = {
            let mut control = self
                .shared
                .control()
                .map_err(|_| RuntimeStartError::ControlUnavailable)?;
            if self.shared.closing.load(Ordering::Acquire) {
                return Err(RuntimeStartError::Closing);
            }
            if control.snapshot.runtime == RuntimePhase::Initializing {
                return Err(RuntimeStartError::NotReady);
            }
            if control.snapshot.runtime != RuntimePhase::Open {
                return Err(RuntimeStartError::Closing);
            }
            if !matches!(
                control.snapshot.slot,
                SlotPhase::Empty | SlotPhase::Finished
            ) {
                return Err(RuntimeStartError::Busy);
            }
            let Some(next) = control.snapshot.generation.checked_add(1) else {
                drop(control);
                self.shared.shutdown();
                return Err(RuntimeStartError::GenerationExhausted);
            };
            control.snapshot.generation = next;
            control.snapshot.slot = SlotPhase::Reserved;
            control.snapshot.observation = None;
            self.shared.stop.store(false, Ordering::Release);
            next
        };
        let request = Request {
            generation,
            launch,
            limits,
            input: exchange.input.into(),
            stdout: exchange.expected_stdout.into(),
            witness: exchange.diagnostic_witness.map(Into::into),
            input_start: exchange.input_start,
        };
        let mut control = self
            .shared
            .control()
            .map_err(|_| RuntimeStartError::ControlUnavailable)?;
        if self.shared.closing.load(Ordering::Acquire) {
            control.snapshot.slot = SlotPhase::Finished;
            control.snapshot.observation = Some(RunObservation::CancelledBeforeSpawn);
            drop(control);
            self.shared.ready.notify_all();
            return Err(RuntimeStartError::Closing);
        }
        control.pending = Some(request);
        drop(control);
        self.shared.ready.notify_one();
        Ok(RunTicket {
            shared: self.shared.clone(),
            generation,
        })
    }
}

impl Drop for ProcessRuntime {
    fn drop(&mut self) {
        self.shared.shutdown();
    }
}

impl RunTicket {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn request_stop(&self) -> Result<StopRequest, RuntimeControlError> {
        let mut control = self.shared.control()?;
        if control.snapshot.generation != self.generation {
            return Ok(StopRequest::Stale);
        }
        if matches!(
            control.snapshot.slot,
            SlotPhase::Empty | SlotPhase::Finished
        ) {
            return Ok(StopRequest::Finished);
        }
        if self.shared.stop.swap(true, Ordering::AcqRel) {
            return Ok(StopRequest::AlreadyRequested);
        }
        if control.snapshot.slot == SlotPhase::Running {
            control.snapshot.slot = SlotPhase::Stopping;
        }
        drop(control);
        self.shared.ready.notify_all();
        self.shared.wake_active();
        Ok(StopRequest::Requested)
    }
}

impl RuntimeMonitor {
    pub fn snapshot(&self) -> Result<RuntimeSnapshot, RuntimeControlError> {
        Ok(self.shared.control()?.snapshot)
    }

    /// Checks completion before joining. Use outside the UI event loop: OS/TLS
    /// finalization has no hard latency guarantee, even after is_finished.
    pub fn try_join(&self) -> Result<RuntimeJoin, RuntimeControlError> {
        let mut join = self
            .shared
            .join
            .lock()
            .map_err(|_| RuntimeControlError::Unavailable)?;
        if join.result != RuntimeJoin::Pending {
            return Ok(join.result);
        }
        if !join.handle.as_ref().is_some_and(JoinHandle::is_finished) {
            return Ok(RuntimeJoin::Pending);
        }
        let handle = join.handle.take();
        drop(join);
        let result = if handle.is_some_and(|handle| handle.join().is_ok()) {
            RuntimeJoin::Joined
        } else {
            RuntimeJoin::Failed
        };
        if result == RuntimeJoin::Failed {
            self.shared.closing.store(true, Ordering::Release);
            if let Ok(mut control) = self.shared.control() {
                control.snapshot.runtime = RuntimePhase::Failed;
            }
        }
        self.shared
            .join
            .lock()
            .map_err(|_| RuntimeControlError::Unavailable)?
            .result = result;
        Ok(result)
    }
}

trait OwnedDriver: 'static {
    fn stop(&mut self);
    fn snapshot(&self) -> ProcessReport;
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<DriveResult>;
}

impl OwnedDriver for SupervisedProcess {
    fn stop(&mut self) {
        self.request_stop();
    }
    fn snapshot(&self) -> ProcessReport {
        self.snapshot()
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<DriveResult> {
        pin!(self.drive()).poll(cx)
    }
}

trait Factory: Send + 'static {
    type Driver: OwnedDriver;
    fn launch(&mut self, request: Request) -> Result<Self::Driver, ProcessStartError>;
}
struct NativeFactory;
impl Factory for NativeFactory {
    type Driver = SupervisedProcess;
    fn launch(&mut self, request: Request) -> Result<Self::Driver, ProcessStartError> {
        SupervisedProcess::spawn_exchange(
            request.launch,
            request.limits,
            ProcessExchange {
                input: &request.input,
                expected_stdout: &request.stdout,
                diagnostic_witness: request.witness.as_deref(),
                input_start: request.input_start,
            },
        )
    }
}

struct WorkerGuard {
    shared: Arc<Shared>,
    normal: bool,
}
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if !self.normal {
            self.shared.closing.store(true, Ordering::Release);
            if let Ok(mut control) = self.shared.control() {
                control.snapshot.runtime = RuntimePhase::Failed;
            }
        }
    }
}

fn worker<F: Factory>(shared: Arc<Shared>, mut factory: F) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            shared.closing.store(true, Ordering::Release);
            if let Ok(mut control) = shared.control() {
                control.snapshot.runtime = RuntimePhase::Failed;
            }
            return;
        }
    };
    let mut guard = WorkerGuard {
        shared: shared.clone(),
        normal: false,
    };
    if let Ok(mut control) = shared.control() {
        control.snapshot.runtime = if shared.closing.load(Ordering::Acquire) {
            RuntimePhase::Closing
        } else {
            RuntimePhase::Open
        };
    }
    loop {
        let request = {
            let Ok(mut control) = shared.control() else {
                break;
            };
            while control.pending.is_none() {
                if shared.closing.load(Ordering::Acquire)
                    && control.snapshot.slot != SlotPhase::Reserved
                {
                    break;
                }
                let Ok(next) = shared.ready.wait(control) else {
                    return;
                };
                control = next;
            }
            let Some(request) = control.pending.take() else {
                break;
            };
            if shared.closing.load(Ordering::Acquire) || shared.stop.load(Ordering::Acquire) {
                control.snapshot.slot = SlotPhase::Stopping;
                drop(control);
                drop(request);
                if let Ok(mut control) = shared.control() {
                    control.snapshot.slot = SlotPhase::Finished;
                    control.snapshot.observation = Some(RunObservation::CancelledBeforeSpawn);
                }
                continue;
            }
            control.snapshot.slot = SlotPhase::Starting;
            request
        };
        let generation = request.generation;
        let launched = {
            let _entered = runtime.enter();
            factory.launch(request)
        };
        match launched {
            Ok(mut owner) => {
                let mut stop_sent = false;
                runtime.block_on(poll_fn(|cx| {
                    *shared
                        .wake
                        .lock()
                        .unwrap_or_else(|error| error.into_inner()) = Some(cx.waker().clone());
                    if !stop_sent
                        && (shared.stop.load(Ordering::Acquire)
                            || shared.closing.load(Ordering::Acquire))
                    {
                        stop_sent = true;
                        owner.stop();
                    }
                    let polled = owner.poll(cx);
                    let snapshot = owner.snapshot();
                    if let Ok(mut control) = shared.control() {
                        debug_assert_eq!(control.snapshot.generation, generation);
                        match polled {
                            Poll::Ready(DriveResult::Unconfirmed(report)) => {
                                shared.closing.store(true, Ordering::Release);
                                control.snapshot.runtime = RuntimePhase::Closing;
                                control.snapshot.slot = SlotPhase::Quarantined;
                                control.snapshot.quarantine_latched = true;
                                control.snapshot.observation =
                                    Some(RunObservation::Unconfirmed(report));
                            }
                            Poll::Ready(DriveResult::Settled(report)) => {
                                control.snapshot.observation =
                                    Some(RunObservation::Settled(report));
                            }
                            Poll::Pending => {
                                if !control.snapshot.quarantine_latched {
                                    control.snapshot.slot = if shared.stop.load(Ordering::Acquire)
                                        || shared.closing.load(Ordering::Acquire)
                                    {
                                        SlotPhase::Stopping
                                    } else {
                                        SlotPhase::Running
                                    };
                                    control.snapshot.observation =
                                        Some(RunObservation::Running(snapshot));
                                }
                            }
                        }
                    }
                    if matches!(polled, Poll::Ready(DriveResult::Settled(_))) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }));
                drop(owner);
                *shared
                    .wake
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = None;
                if let Ok(mut control) = shared.control() {
                    control.snapshot.slot = SlotPhase::Finished;
                }
            }
            Err(error) => {
                shared.closing.store(true, Ordering::Release);
                if let Ok(mut control) = shared.control() {
                    control.snapshot.runtime = RuntimePhase::Closing;
                    control.snapshot.slot = SlotPhase::Finished;
                    control.snapshot.observation = Some(RunObservation::StartFailed(error));
                }
            }
        }
    }
    if let Ok(mut control) = shared.control() {
        control.snapshot.runtime = RuntimePhase::Closing;
    }
    drop(runtime);
    if let Ok(mut control) = shared.control() {
        control.snapshot.runtime = RuntimePhase::Closed;
    }
    guard.normal = true;
}

#[cfg(test)]
mod tests;
