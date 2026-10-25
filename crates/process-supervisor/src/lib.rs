//! Bounded supervision of one trusted child, outside the pure audit domain.
//!
//! This internal API requires a driven Tokio runtime with I/O and time enabled.
//! It neither sandboxes the executable nor owns its descendants. Keep the owner
//! and runtime alive after `Unconfirmed`. Dropping them is not confirmed cleanup.

#![forbid(unsafe_code)]

mod exact;
mod launch;
mod ports;
mod report;
pub mod runtime;

pub use launch::{ProcessLaunch, ProcessStartError};
pub use report::{
    ChannelEnd, ChannelReport, DiagnosticWitnessState, DriveResult, InputGateState, ProcessExit,
    ProcessReport, ProcessStop,
};

use exact::ExactMatch;
use ports::{InputPort, ReadPort, ReadStep};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::process::Child;
use tokio::time::{Instant, Sleep, sleep_until};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputStart {
    Immediate,
    AfterExpectedStdout,
}

/// Bounded bytes copied before spawning, with an explicit input admission point.
pub struct ProcessExchange<'a> {
    pub input: &'a [u8],
    pub expected_stdout: &'a [u8],
    pub diagnostic_witness: Option<&'a [u8]>,
    pub input_start: InputStart,
}

/// Technical ceilings for this bounded exchange, not product requirements.
#[derive(Clone, Copy, Debug)]
pub struct ProcessLimits {
    pub execution_timeout: Duration,
    pub cleanup_timeout: Duration,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
}

impl ProcessLimits {
    fn valid(self) -> bool {
        [self.execution_timeout, self.cleanup_timeout]
            .into_iter()
            .all(|d| (Duration::from_millis(1)..=Duration::from_secs(60)).contains(&d))
            && self.stdout_bytes <= 1_048_576
            && self.stderr_bytes <= 1_048_576
    }
}

fn validate_exchange(
    limits: ProcessLimits,
    exchange: &ProcessExchange<'_>,
) -> Result<(), ProcessStartError> {
    if !limits.valid() {
        return Err(ProcessStartError::InvalidLimits);
    }
    if exchange.input.len() > 8192
        || exchange.expected_stdout.len() > 8192
        || exchange
            .diagnostic_witness
            .is_some_and(|bytes| bytes.len() > 8192)
    {
        return Err(ProcessStartError::ExchangeTooLarge);
    }
    if exchange.expected_stdout.len() > limits.stdout_bytes
        || exchange
            .diagnostic_witness
            .is_some_and(|bytes| bytes.len() > limits.stderr_bytes)
    {
        return Err(ProcessStartError::InvalidLimits);
    }
    Ok(())
}

/// Owns the child, all ports and unfinished operations across cancelled drives.
///
/// No raw plan, protocol or diagnostic bytes are exposed through formatting.
#[must_use = "drive the owner until cleanup is confirmed"]
pub struct SupervisedProcess {
    child: Child,
    input: InputPort<tokio::process::ChildStdin>,
    stdout: ReadPort<tokio::process::ChildStdout>,
    stderr: ReadPort<tokio::process::ChildStderr>,
    stdout_match: ExactMatch,
    stderr_match: Option<ExactMatch>,
    report: ProcessReport,
    timer: Pin<Box<Sleep>>,
    cleanup_timeout: Duration,
}

impl SupervisedProcess {
    /// Spawns a trusted executable with cleared environment and redirected ports.
    ///
    /// Must run inside a Tokio runtime with I/O and time enabled. OS process
    /// creation is synchronous and is not interruptible by the execution timer.
    /// A spawn error is not a general guarantee that the OS performed no effect.
    pub fn spawn(
        launch: ProcessLaunch,
        limits: ProcessLimits,
        input: &[u8],
        expected_stdout: &[u8],
    ) -> Result<Self, ProcessStartError> {
        Self::spawn_exchange(
            launch,
            limits,
            ProcessExchange {
                input,
                expected_stdout,
                diagnostic_witness: None,
                input_start: InputStart::Immediate,
            },
        )
    }

    /// Requires an exact, bounded diagnostic witness from this trusted peer.
    ///
    /// Nothing from stderr is logged, parsed or returned. Matching is confirmed
    /// only at EOF. This does not authenticate an arbitrary or malicious program.
    /// An empty witness requires empty stderr, unlike the default discard policy.
    pub fn spawn_with_diagnostic_witness(
        launch: ProcessLaunch,
        limits: ProcessLimits,
        input: &[u8],
        expected_stdout: &[u8],
        expected_stderr: &[u8],
    ) -> Result<Self, ProcessStartError> {
        Self::spawn_exchange(
            launch,
            limits,
            ProcessExchange {
                input,
                expected_stdout,
                diagnostic_witness: Some(expected_stderr),
                input_start: InputStart::Immediate,
            },
        )
    }

    /// Optionally waits for the whole exact stdout prefix before sending input.
    /// Final success still requires EOF, so extra later output cannot pass.
    pub fn spawn_exchange(
        launch: ProcessLaunch,
        limits: ProcessLimits,
        exchange: ProcessExchange<'_>,
    ) -> Result<Self, ProcessStartError> {
        validate_exchange(limits, &exchange)?;
        let ProcessExchange {
            input,
            expected_stdout,
            diagnostic_witness: witness,
            input_start,
        } = exchange;
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(ProcessStartError::RuntimeMissing);
        }
        let deadline = Instant::now()
            .checked_add(limits.execution_timeout)
            .and_then(|d| d.checked_add(limits.cleanup_timeout).map(|_| d))
            .ok_or(ProcessStartError::InvalidLimits)?;
        // Construct the timer and bounded copies before allowing a process effect.
        let timer = Box::pin(sleep_until(deadline));
        let bytes = input.into();
        let stdout_match = ExactMatch::new(expected_stdout);
        let stderr_match = witness.map(ExactMatch::new);
        let mut child = launch.spawn()?;
        // The launch builder always requests all three pipes. No user can edit it.
        let stdin = child.stdin.take().expect("launch must create stdin");
        let stdout = child.stdout.take().expect("launch must create stdout");
        let stderr = child.stderr.take().expect("launch must create stderr");
        let mut report = ProcessReport::initial();
        report.input_gate = match input_start {
            InputStart::Immediate => InputGateState::Immediate,
            InputStart::AfterExpectedStdout if expected_stdout.is_empty() => InputGateState::Opened,
            InputStart::AfterExpectedStdout => InputGateState::Waiting,
        };
        Ok(Self {
            child,
            input: InputPort::new(stdin, bytes),
            stdout: ReadPort::new(stdout, limits.stdout_bytes),
            stderr: ReadPort::new(stderr, limits.stderr_bytes),
            stdout_match,
            stderr_match,
            report,
            timer,
            cleanup_timeout: limits.cleanup_timeout,
        })
    }

    /// Latches cancellation once. Cleanup continues when `drive` is polled.
    pub fn request_stop(&mut self) {
        if !self.snapshot().is_settled() {
            self.stop(ProcessStop::Cancelled);
        }
    }

    /// Returns only scalar facts. A successful write is not a protocol ACK.
    pub fn snapshot(&self) -> ProcessReport {
        let mut report = self.report;
        self.input.project(&mut report);
        report.stdout = self.stdout.report();
        report.stderr = self.stderr.report();
        report.stdout_matches = self.stdout_match.matches(report.stdout);
        report.diagnostic_witness = self
            .stderr_match
            .as_ref()
            .map_or(DiagnosticWitnessState::NotRequested, |witness| {
                witness.state(report.stderr)
            });
        report
    }

    /// Runs until all owned operations settle or cleanup can no longer be proved
    /// within its deadline. Cancelling this future does not drop the owner.
    ///
    /// After `Unconfirmed`, retain this owner and runtime. Another drive may
    /// collect late facts, but does not extend deadlines or start another child.
    pub async fn drive(&mut self) -> DriveResult {
        poll_fn(|cx| self.poll_drive(cx)).await
    }

    fn stop(&mut self, reason: ProcessStop) {
        if self.report.first_stop.is_some() {
            return;
        }
        self.report.first_stop = Some(reason);
        // A failed clock addition cannot silently remove the cleanup deadline.
        let now = Instant::now();
        self.timer
            .as_mut()
            .reset(now.checked_add(self.cleanup_timeout).unwrap_or(now));
        if self.report.exit.is_none() {
            self.report.kill_requested = true;
            self.report.kill_failed = self.child.start_kill().is_err();
        }
    }

    fn poll_drive(&mut self, cx: &mut Context<'_>) -> Poll<DriveResult> {
        let settled = self.snapshot();
        if settled.is_settled() {
            return Poll::Ready(DriveResult::Settled(settled));
        }
        // Check time before doing more input work, even during an output flood.
        if self.report.first_stop.is_none() && self.timer.as_mut().poll(cx).is_ready() {
            self.stop(ProcessStop::Deadline);
        }
        let deferred =
            self.report.input_gate == InputGateState::Waiting && self.report.first_stop.is_none();
        if !deferred && let Some(reason) = self.input.poll(cx, self.report.first_stop.is_some()) {
            self.stop(reason);
        }

        match self.stdout.poll(cx) {
            ReadStep::Data => {
                let start = self.stdout.chunk_start();
                let bytes = self.stdout.chunk();
                if !self.stdout_match.observe(start, bytes) {
                    self.stop(ProcessStop::StdoutMismatch);
                } else if self.report.first_stop.is_none()
                    && self.report.input_gate == InputGateState::Waiting
                    && self.stdout_match.prefix_complete(self.stdout.report())
                {
                    self.report.input_gate = InputGateState::Opened;
                }
            }
            ReadStep::Eof => {
                if !self.stdout_match.matches(self.stdout.report()) {
                    self.stop(ProcessStop::StdoutMismatch);
                }
            }
            ReadStep::Failed => self.stop(ProcessStop::StdoutReadFailed),
            ReadStep::Limited => self.stop(ProcessStop::StdoutLimit),
            ReadStep::Pending => {}
        }
        self.stdout.clear_chunk();
        match self.stderr.poll(cx) {
            ReadStep::Data => {
                if self.stderr_match.as_mut().is_some_and(|witness| {
                    !witness.observe(self.stderr.chunk_start(), self.stderr.chunk())
                }) {
                    self.stop(ProcessStop::StderrMismatch);
                }
            }
            ReadStep::Eof => {
                if self
                    .stderr_match
                    .as_ref()
                    .is_some_and(|witness| !witness.matches(self.stderr.report()))
                {
                    self.stop(ProcessStop::StderrMismatch);
                }
            }
            ReadStep::Failed => self.stop(ProcessStop::StderrReadFailed),
            ReadStep::Limited => self.stop(ProcessStop::StderrLimit),
            _ => {}
        }
        self.stderr.clear_chunk();

        // A STOP discovered while input was deferred still needs its cleanup step.
        // No earlier input step ran in this poll, preserving the work bound.
        if deferred
            && self.report.first_stop.is_some()
            && let Some(reason) = self.input.poll(cx, true)
        {
            self.stop(reason);
        }

        if self.report.exit.is_none() {
            // wait is cancellation safe. Its pipe fields have already been taken.
            let exit = { pin!(self.child.wait()).poll(cx) };
            match exit {
                Poll::Ready(Ok(status)) => {
                    self.report.exit = Some(ProcessExit::from_status(status));
                    if !status.success() {
                        self.stop(ProcessStop::ExitUnsuccessful);
                    }
                }
                Poll::Ready(Err(_)) => {
                    self.report.wait_failed = true;
                    self.stop(ProcessStop::WaitFailed);
                }
                Poll::Pending => {}
            }
        }
        let report = self.snapshot();
        if report.is_settled() {
            return Poll::Ready(DriveResult::Settled(report));
        }
        if self.report.first_stop.is_some() && self.timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DriveResult::Unconfirmed(report));
        }
        Poll::Pending
    }
}
