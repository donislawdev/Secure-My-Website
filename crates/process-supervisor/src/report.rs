use std::process::ExitStatus;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessStop {
    Cancelled,
    Deadline,
    InputWriteFailed,
    InputFlushFailed,
    StdoutReadFailed,
    StderrReadFailed,
    StdoutLimit,
    StderrLimit,
    StdoutMismatch,
    StderrMismatch,
    ExitUnsuccessful,
    WaitFailed,
}

/// Whether the caller required and received its whole diagnostic witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticWitnessState {
    NotRequested,
    Pending,
    Matched,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputGateState {
    Immediate,
    Waiting,
    Opened,
    FirstOpened,
    WaitingSecond,
    SecondOpened,
}

/// EOF, terminal I/O failure, and deliberate local close remain distinct facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelEnd {
    Open,
    Eof,
    Failed,
    LimitClosed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelReport {
    pub end: ChannelEnd,
    pub observed_bytes: usize,
}

impl ChannelReport {
    pub(crate) const fn initial() -> Self {
        Self {
            end: ChannelEnd::Open,
            observed_bytes: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessExit {
    Success,
    Code(i32),
    OtherFailure,
}

impl ProcessExit {
    pub(crate) fn from_status(status: ExitStatus) -> Self {
        if status.success() {
            Self::Success
        } else {
            status.code().map_or(Self::OtherFailure, Self::Code)
        }
    }
}

/// Snapshot with no raw bytes. API acceptance and flush are not a child ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessReport {
    pub first_stop: Option<ProcessStop>,
    pub kill_requested: bool,
    pub kill_failed: bool,
    pub wait_failed: bool,
    pub exit: Option<ProcessExit>,
    pub write_invoked: bool,
    pub input_gate: InputGateState,
    pub accepted_input_bytes: usize,
    pub flush_confirmed: bool,
    pub input_complete: bool,
    pub input_write_failed: bool,
    pub input_flush_failed: bool,
    pub stdin_closed: bool,
    pub stdout: ChannelReport,
    pub stderr: ChannelReport,
    pub stdout_matches: bool,
    pub diagnostic_witness: DiagnosticWitnessState,
}

impl ProcessReport {
    pub(crate) const fn initial() -> Self {
        Self {
            first_stop: None,
            kill_requested: false,
            kill_failed: false,
            wait_failed: false,
            exit: None,
            write_invoked: false,
            input_gate: InputGateState::Immediate,
            accepted_input_bytes: 0,
            flush_confirmed: false,
            input_complete: false,
            input_write_failed: false,
            input_flush_failed: false,
            stdin_closed: false,
            stdout: ChannelReport::initial(),
            stderr: ChannelReport::initial(),
            stdout_matches: false,
            diagnostic_witness: DiagnosticWitnessState::NotRequested,
        }
    }

    pub fn is_settled(self) -> bool {
        self.exit.is_some()
            && self.stdin_closed
            && self.stdout.end != ChannelEnd::Open
            && self.stderr.end != ChannelEnd::Open
    }

    pub fn is_success(self) -> bool {
        self.is_settled()
            && self.first_stop.is_none()
            && !self.kill_requested
            && !self.kill_failed
            && !self.wait_failed
            && !self.input_write_failed
            && !self.input_flush_failed
            && self.exit == Some(ProcessExit::Success)
            && self.input_complete
            && matches!(
                self.input_gate,
                InputGateState::Immediate | InputGateState::Opened | InputGateState::SecondOpened
            )
            && self.flush_confirmed
            && self.stdout.end == ChannelEnd::Eof
            && self.stderr.end == ChannelEnd::Eof
            && self.stdout_matches
            && matches!(
                self.diagnostic_witness,
                DiagnosticWitnessState::NotRequested | DiagnosticWitnessState::Matched
            )
    }
}

#[must_use = "Unconfirmed retains unfinished cleanup in the process owner"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriveResult {
    Settled(ProcessReport),
    Unconfirmed(ProcessReport),
}

impl DriveResult {
    pub fn report(self) -> ProcessReport {
        match self {
            Self::Settled(report) | Self::Unconfirmed(report) => report,
        }
    }
}
