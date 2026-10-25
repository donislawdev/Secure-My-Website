//! Bounded supervision of one trusted child, outside the pure audit domain.
//!
//! This internal API requires a driven Tokio runtime with I/O and time enabled.
//! It neither sandboxes the executable nor owns its descendants. Keep the owner
//! and runtime alive after `Unconfirmed`. Dropping them is not confirmed cleanup.

#![forbid(unsafe_code)]

mod launch;
mod ports;
mod report;

pub use launch::{ProcessLaunch, ProcessStartError};
pub use report::{ChannelEnd, ChannelReport, DriveResult, ProcessExit, ProcessReport, ProcessStop};

use ports::{InputPort, ReadPort, ReadStep};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::process::Child;
use tokio::time::{Instant, Sleep, sleep_until};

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

/// Owns the child, all ports and unfinished operations across cancelled drives.
///
/// No raw plan, protocol or diagnostic bytes are exposed through formatting.
#[must_use = "drive the owner until cleanup is confirmed"]
pub struct SupervisedProcess {
    child: Child,
    input: InputPort<tokio::process::ChildStdin>,
    stdout: ReadPort<tokio::process::ChildStdout>,
    stderr: ReadPort<tokio::process::ChildStderr>,
    expected: Box<[u8]>,
    output_mismatch: bool,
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
        if !limits.valid() {
            return Err(ProcessStartError::InvalidLimits);
        }
        if input.len() > 8192 || expected_stdout.len() > 8192 {
            return Err(ProcessStartError::ExchangeTooLarge);
        }
        if expected_stdout.len() > limits.stdout_bytes {
            return Err(ProcessStartError::InvalidLimits);
        }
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
        let expected = expected_stdout.into();
        let mut child = launch.spawn()?;
        // The launch builder always requests all three pipes. No user can edit it.
        let stdin = child.stdin.take().expect("launch must create stdin");
        let stdout = child.stdout.take().expect("launch must create stdout");
        let stderr = child.stderr.take().expect("launch must create stderr");
        Ok(Self {
            child,
            input: InputPort::new(stdin, bytes),
            stdout: ReadPort::new(stdout, limits.stdout_bytes),
            stderr: ReadPort::new(stderr, limits.stderr_bytes),
            expected,
            output_mismatch: false,
            report: ProcessReport::initial(),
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
        report.stdout_matches = !self.output_mismatch
            && report.stdout.end == ChannelEnd::Eof
            && report.stdout.observed_bytes == self.expected.len();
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
        if let Some(reason) = self.input.poll(cx, self.report.first_stop.is_some()) {
            self.stop(reason);
        }

        match self.stdout.poll(cx) {
            ReadStep::Data => {
                let start = self.stdout.chunk_start();
                let bytes = self.stdout.chunk();
                if self.expected.get(start..start + bytes.len()) != Some(bytes) {
                    self.output_mismatch = true;
                    self.stop(ProcessStop::StdoutMismatch);
                }
            }
            ReadStep::Eof => {
                if self.stdout.report().observed_bytes != self.expected.len() {
                    self.output_mismatch = true;
                    self.stop(ProcessStop::StdoutMismatch);
                }
            }
            ReadStep::Failed => self.stop(ProcessStop::StdoutReadFailed),
            ReadStep::Limited => self.stop(ProcessStop::StdoutLimit),
            ReadStep::Pending => {}
        }
        self.stdout.clear_chunk();
        match self.stderr.poll(cx) {
            ReadStep::Failed => self.stop(ProcessStop::StderrReadFailed),
            ReadStep::Limited => self.stop(ProcessStop::StderrLimit),
            _ => {}
        }
        self.stderr.clear_chunk();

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
