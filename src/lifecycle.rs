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

/// Observed execution conditions, including the condition that initiated stopping.
///
/// These flags are not security findings or an event history.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TerminationIssues {
    pub runtime_failed: bool,
    pub access_unavailable: bool,
    pub limit_reached: bool,
}

impl TerminationIssues {
    const fn observe(self, reason: StopReason) -> Self {
        Self {
            runtime_failed: self.runtime_failed || matches!(reason, StopReason::RuntimeFailed),
            access_unavailable: self.access_unavailable
                || matches!(reason, StopReason::AccessUnavailable),
            limit_reached: self.limit_reached || matches!(reason, StopReason::LimitReached),
        }
    }
}

/// The first stopping condition together with all observed execution issues.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminationFacts {
    pub reason: StopReason,
    pub issues: TerminationIssues,
}

impl TerminationFacts {
    fn new(reason: StopReason) -> Self {
        Self {
            reason,
            issues: TerminationIssues::default().observe(reason),
        }
    }

    const fn observe(self, reason: StopReason) -> Self {
        Self {
            reason: self.reason,
            issues: self.issues.observe(reason),
        }
    }
}

/// Completion facts, independent of findings and audit coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunCompletion {
    pub reason: StopReason,
    pub cleanup: CleanupStatus,
    pub issues: TerminationIssues,
}

/// An immutable payload for a final write and its corresponding acknowledgement.
///
/// Equality distinguishes writes within one lifecycle because issues only grow.
/// The executor must still verify the run and operation that own an acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalRecordSnapshot {
    completion: RunCompletion,
}

impl FinalRecordSnapshot {
    pub const fn completion(self) -> RunCompletion {
        self.completion
    }
}

/// A snapshot of one execution's lifecycle, not a persistence schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunState {
    Ready,
    RecordingStart {
        pending_stop: Option<TerminationFacts>,
    },
    EstablishingAccess,
    Discovering,
    Stopping(TerminationFacts),
    RecordingEnd {
        current: RunCompletion,
        pending: FinalRecordSnapshot,
    },
    Finished(RunCompletion),
    CancelledBeforeStart,
    InitialRecordFailed {
        pending_stop: Option<TerminationFacts>,
    },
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
    FinalRecordStored(FinalRecordSnapshot),
    FinalRecordFailed(FinalRecordSnapshot),
}

/// The next effect to schedule. Returning it does not execute it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum LifecycleAction {
    None,
    PersistInitialRecord,
    EstablishAccess,
    Discover,
    StopWork,
    PersistFinalRecord(FinalRecordSnapshot),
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
                    pending_stop: Some(match pending_stop {
                        Some(facts) => facts.observe(reason),
                        None => TerminationFacts::new(reason),
                    }),
                },
                LifecycleAction::None,
            ))
        }
        RunState::EstablishingAccess if reason != StopReason::DiscoveryCompleted => Some((
            RunState::Stopping(TerminationFacts::new(reason)),
            LifecycleAction::StopWork,
        )),
        RunState::Discovering => Some((
            RunState::Stopping(TerminationFacts::new(reason)),
            LifecycleAction::StopWork,
        )),
        RunState::Stopping(facts) => Some((
            RunState::Stopping(facts.observe(reason)),
            LifecycleAction::None,
        )),
        RunState::RecordingEnd { current, pending } => Some((
            RunState::RecordingEnd {
                current: RunCompletion {
                    issues: current.issues.observe(reason),
                    ..current
                },
                pending,
            },
            LifecycleAction::None,
        )),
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

fn confirmation_transition(
    state: RunState,
    event: LifecycleEvent,
) -> Option<(RunState, LifecycleAction)> {
    match (state, event) {
        (RunState::RecordingStart { pending_stop }, LifecycleEvent::InitialRecordStored) => {
            Some(match pending_stop {
                Some(facts) => (RunState::Stopping(facts), LifecycleAction::StopWork),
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
            RunState::Stopping(facts),
            LifecycleEvent::WorkStopped | LifecycleEvent::WorkStopFailed,
        ) => {
            let cleanup = match event {
                LifecycleEvent::WorkStopped => CleanupStatus::Confirmed,
                _ => CleanupStatus::Unconfirmed,
            };
            Some(record_completion(RunCompletion {
                reason: facts.reason,
                cleanup,
                issues: facts.issues,
            }))
        }
        (
            RunState::RecordingEnd { current, pending },
            LifecycleEvent::FinalRecordStored(snapshot),
        ) if snapshot == pending => {
            if current == snapshot.completion() {
                Some((RunState::Finished(current), LifecycleAction::None))
            } else {
                Some(record_completion(current))
            }
        }
        (
            RunState::RecordingEnd { current, pending },
            LifecycleEvent::FinalRecordFailed(snapshot),
        ) if snapshot == pending => {
            Some((RunState::FinalRecordFailed(current), LifecycleAction::None))
        }
        _ => None,
    }
}

fn record_completion(current: RunCompletion) -> (RunState, LifecycleAction) {
    let pending = FinalRecordSnapshot {
        completion: current,
    };
    (
        RunState::RecordingEnd { current, pending },
        LifecycleAction::PersistFinalRecord(pending),
    )
}
