//! Orders lifecycle effects without performing them.

/// The first condition that requested termination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopReason {
    Requested,
    DiscoveryCompleted,
    AccessUnavailable,
    LimitReached,
    RuntimeFailed,
}

/// Whether the executor confirmed that its work has stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupStatus {
    Confirmed,
    Unconfirmed,
}

/// Completion facts, independent of findings and audit coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunCompletion {
    pub reason: StopReason,
    pub cleanup: CleanupStatus,
}

/// A snapshot of one execution's lifecycle, not a persistence schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunState {
    Ready,
    RecordingStart { pending_stop: Option<StopReason> },
    EstablishingAccess,
    Discovering,
    Stopping(StopReason),
    RecordingEnd(RunCompletion),
    Finished(RunCompletion),
    CancelledBeforeStart,
    InitialRecordFailed { pending_stop: Option<StopReason> },
    FinalRecordFailed(RunCompletion),
}

/// Facts supplied by the trusted executor after checking their correlation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleEvent {
    StartRequested,
    InitialRecordStored,
    InitialRecordFailed,
    AccessReady,
    AccessUnavailable,
    DiscoveryCompleted,
    LimitReached,
    RuntimeFailed,
    StopRequested,
    WorkStopped,
    WorkStopFailed,
    FinalRecordStored,
    FinalRecordFailed,
}

/// The next effect to schedule; returning it does not execute it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum LifecycleAction {
    None,
    PersistInitialRecord,
    EstablishAccess,
    Discover,
    StopWork,
    PersistFinalRecord,
}

/// A rejected event. It carries no external error text or sensitive payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidTransition {
    pub state: RunState,
    pub event: LifecycleEvent,
}

/// Owns one lifecycle. The executor owns I/O, deadlines and run correlation.
#[derive(Debug)]
pub struct RunLifecycle {
    state: RunState,
}

impl RunLifecycle {
    pub const fn new() -> Self {
        Self {
            state: RunState::Ready,
        }
    }

    pub const fn state(&self) -> RunState {
        self.state
    }

    /// Rejects unsupported events without changing the current state.
    pub fn apply(&mut self, event: LifecycleEvent) -> Result<LifecycleAction, InvalidTransition> {
        let next = if event == LifecycleEvent::StartRequested {
            Some(match self.state {
                RunState::Ready => (
                    RunState::RecordingStart { pending_stop: None },
                    LifecycleAction::PersistInitialRecord,
                ),
                _ => (self.state, LifecycleAction::None),
            })
        } else if let Some(reason) = termination_reason(event) {
            termination_transition(self.state, reason)
        } else {
            confirmation_transition(self.state, event)
        };

        match next {
            Some((state, action)) => {
                self.state = state;
                Ok(action)
            }
            None => Err(InvalidTransition {
                state: self.state,
                event,
            }),
        }
    }
}

impl Default for RunLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

const fn termination_reason(event: LifecycleEvent) -> Option<StopReason> {
    match event {
        LifecycleEvent::StopRequested => Some(StopReason::Requested),
        LifecycleEvent::DiscoveryCompleted => Some(StopReason::DiscoveryCompleted),
        LifecycleEvent::AccessUnavailable => Some(StopReason::AccessUnavailable),
        LifecycleEvent::LimitReached => Some(StopReason::LimitReached),
        LifecycleEvent::RuntimeFailed => Some(StopReason::RuntimeFailed),
        _ => None,
    }
}

fn termination_transition(
    state: RunState,
    reason: StopReason,
) -> Option<(RunState, LifecycleAction)> {
    match state {
        RunState::Ready if reason == StopReason::Requested => {
            Some((RunState::CancelledBeforeStart, LifecycleAction::None))
        }
        RunState::RecordingStart { pending_stop }
            if matches!(
                reason,
                StopReason::Requested | StopReason::LimitReached | StopReason::RuntimeFailed
            ) =>
        {
            // Resolve the in-flight write before scheduling any other effect.
            Some((
                RunState::RecordingStart {
                    pending_stop: pending_stop.or(Some(reason)),
                },
                LifecycleAction::None,
            ))
        }
        RunState::EstablishingAccess if reason != StopReason::DiscoveryCompleted => {
            Some((RunState::Stopping(reason), LifecycleAction::StopWork))
        }
        RunState::Discovering => Some((RunState::Stopping(reason), LifecycleAction::StopWork)),
        RunState::Stopping(_) | RunState::RecordingEnd(_) => Some((state, LifecycleAction::None)),
        RunState::Finished(_)
        | RunState::CancelledBeforeStart
        | RunState::InitialRecordFailed { .. }
        | RunState::FinalRecordFailed(_)
            if reason == StopReason::Requested =>
        {
            Some((state, LifecycleAction::None))
        }
        _ => None,
    }
}

const fn confirmation_transition(
    state: RunState,
    event: LifecycleEvent,
) -> Option<(RunState, LifecycleAction)> {
    match (state, event) {
        (RunState::RecordingStart { pending_stop }, LifecycleEvent::InitialRecordStored) => {
            Some(match pending_stop {
                Some(reason) => (RunState::Stopping(reason), LifecycleAction::StopWork),
                None => (
                    RunState::EstablishingAccess,
                    LifecycleAction::EstablishAccess,
                ),
            })
        }
        (RunState::RecordingStart { pending_stop }, LifecycleEvent::InitialRecordFailed) => Some((
            RunState::InitialRecordFailed { pending_stop },
            LifecycleAction::None,
        )),
        (RunState::EstablishingAccess, LifecycleEvent::AccessReady) => {
            Some((RunState::Discovering, LifecycleAction::Discover))
        }
        (
            RunState::Stopping(reason),
            LifecycleEvent::WorkStopped | LifecycleEvent::WorkStopFailed,
        ) => {
            let cleanup = match event {
                LifecycleEvent::WorkStopped => CleanupStatus::Confirmed,
                _ => CleanupStatus::Unconfirmed,
            };
            Some((
                RunState::RecordingEnd(RunCompletion { reason, cleanup }),
                LifecycleAction::PersistFinalRecord,
            ))
        }
        (RunState::RecordingEnd(completion), LifecycleEvent::FinalRecordStored) => {
            Some((RunState::Finished(completion), LifecycleAction::None))
        }
        (RunState::RecordingEnd(completion), LifecycleEvent::FinalRecordFailed) => Some((
            RunState::FinalRecordFailed(completion),
            LifecycleAction::None,
        )),
        _ => None,
    }
}
