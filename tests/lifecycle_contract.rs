use audit_core::lifecycle::{
    CleanupStatus, LifecycleAction as Action, LifecycleEvent as Event, RunCompletion, RunLifecycle,
    RunState, StopReason,
};

fn record_start(run: &mut RunLifecycle) {
    assert_eq!(
        run.apply(Event::StartRequested),
        Ok(Action::PersistInitialRecord)
    );
}

fn enter_access(run: &mut RunLifecycle) {
    record_start(run);
    assert_eq!(
        run.apply(Event::InitialRecordStored),
        Ok(Action::EstablishAccess)
    );
}

fn enter_discovery(run: &mut RunLifecycle) {
    enter_access(run);
    assert_eq!(run.apply(Event::AccessReady), Ok(Action::Discover));
}

fn completion(reason: StopReason, cleanup: CleanupStatus) -> RunCompletion {
    RunCompletion { reason, cleanup }
}

#[test]
fn effects_follow_the_persist_access_discover_stop_persist_order() {
    let mut run = RunLifecycle::new();
    assert_eq!(run.state(), RunState::Ready);
    enter_discovery(&mut run);
    assert_eq!(run.state(), RunState::Discovering);
    assert_eq!(run.apply(Event::DiscoveryCompleted), Ok(Action::StopWork));
    assert_eq!(
        run.apply(Event::WorkStopped),
        Ok(Action::PersistFinalRecord)
    );
    assert_eq!(run.apply(Event::FinalRecordStored), Ok(Action::None));
    assert_eq!(
        run.state(),
        RunState::Finished(completion(
            StopReason::DiscoveryCompleted,
            CleanupStatus::Confirmed,
        ))
    );
}

#[test]
fn initial_storage_failure_never_requests_access_or_discovery() {
    let mut run = RunLifecycle::new();
    record_start(&mut run);
    assert_eq!(run.apply(Event::InitialRecordFailed), Ok(Action::None));
    assert_eq!(
        run.state(),
        RunState::InitialRecordFailed { pending_stop: None }
    );
    let before = run.state();
    assert!(run.apply(Event::InitialRecordStored).is_err());
    assert!(run.apply(Event::AccessReady).is_err());
    assert_eq!(run.state(), before);
}

#[test]
fn access_readiness_cannot_skip_storage_and_discovery_cannot_skip_access() {
    let mut run = RunLifecycle::new();
    record_start(&mut run);
    let waiting_for_storage = run.state();
    assert!(run.apply(Event::AccessReady).is_err());
    assert!(run.apply(Event::DiscoveryCompleted).is_err());
    assert_eq!(run.state(), waiting_for_storage);
    assert_eq!(
        run.apply(Event::InitialRecordStored),
        Ok(Action::EstablishAccess)
    );
    assert!(run.apply(Event::DiscoveryCompleted).is_err());
    assert_eq!(run.state(), RunState::EstablishingAccess);
    assert_eq!(run.apply(Event::AccessUnavailable), Ok(Action::StopWork));
    assert_eq!(
        run.state(),
        RunState::Stopping(StopReason::AccessUnavailable)
    );
}

#[test]
fn stop_before_start_never_schedules_io() {
    let mut run = RunLifecycle::new();
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(run.state(), RunState::CancelledBeforeStart);
    assert_eq!(run.apply(Event::StartRequested), Ok(Action::None));
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(run.state(), RunState::CancelledBeforeStart);
}

#[test]
fn stop_during_initial_write_waits_for_its_outcome_without_starting_access() {
    let mut run = RunLifecycle::new();
    record_start(&mut run);
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(run.apply(Event::InitialRecordStored), Ok(Action::StopWork));
    assert_eq!(run.state(), RunState::Stopping(StopReason::Requested));
    assert!(run.apply(Event::AccessReady).is_err());

    let mut failed = RunLifecycle::new();
    record_start(&mut failed);
    assert_eq!(failed.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(failed.apply(Event::InitialRecordFailed), Ok(Action::None));
    assert_eq!(
        failed.state(),
        RunState::InitialRecordFailed {
            pending_stop: Some(StopReason::Requested),
        }
    );
}

#[test]
fn late_access_confirmation_cannot_revive_a_stopped_run() {
    let mut run = RunLifecycle::new();
    enter_access(&mut run);
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::StopWork));
    let before = run.state();
    assert!(run.apply(Event::AccessReady).is_err());
    assert_eq!(run.state(), before);
    assert_eq!(
        run.apply(Event::WorkStopped),
        Ok(Action::PersistFinalRecord)
    );
    assert!(run.apply(Event::AccessReady).is_err());
    assert_eq!(run.apply(Event::FinalRecordStored), Ok(Action::None));
    let final_state = run.state();
    assert!(run.apply(Event::AccessReady).is_err());
    assert_eq!(run.state(), final_state);
}

#[test]
fn all_selected_ending_causes_use_the_same_stop_and_record_path() {
    let causes = [
        (Event::DiscoveryCompleted, StopReason::DiscoveryCompleted),
        (Event::StopRequested, StopReason::Requested),
        (Event::LimitReached, StopReason::LimitReached),
        (Event::AccessUnavailable, StopReason::AccessUnavailable),
        (Event::RuntimeFailed, StopReason::RuntimeFailed),
    ];
    for (event, reason) in causes {
        let mut run = RunLifecycle::new();
        enter_discovery(&mut run);
        assert_eq!(run.apply(event), Ok(Action::StopWork));
        assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
        assert_eq!(
            run.apply(Event::WorkStopped),
            Ok(Action::PersistFinalRecord)
        );
        assert_eq!(run.apply(Event::FinalRecordStored), Ok(Action::None));
        assert_eq!(
            run.state(),
            RunState::Finished(completion(reason, CleanupStatus::Confirmed))
        );
    }
}

#[test]
fn unconfirmed_cleanup_is_preserved_even_when_the_final_record_succeeds() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::StopWork));
    assert_eq!(
        run.apply(Event::WorkStopFailed),
        Ok(Action::PersistFinalRecord)
    );
    let expected = completion(StopReason::Requested, CleanupStatus::Unconfirmed);
    assert_eq!(run.state(), RunState::RecordingEnd(expected));
    assert_eq!(run.apply(Event::FinalRecordStored), Ok(Action::None));
    assert_eq!(run.state(), RunState::Finished(expected));
}

#[test]
fn failed_final_write_preserves_completion_facts_without_claiming_persistence() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::LimitReached), Ok(Action::StopWork));
    assert_eq!(
        run.apply(Event::WorkStopped),
        Ok(Action::PersistFinalRecord)
    );
    assert_eq!(run.apply(Event::FinalRecordFailed), Ok(Action::None));
    let expected = RunState::FinalRecordFailed(completion(
        StopReason::LimitReached,
        CleanupStatus::Confirmed,
    ));
    assert_eq!(run.state(), expected);
    assert!(run.apply(Event::FinalRecordStored).is_err());
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(run.state(), expected);
}

#[test]
fn repeated_start_does_not_duplicate_effects_or_replace_pending_stop() {
    let mut run = RunLifecycle::new();
    record_start(&mut run);
    assert_eq!(run.apply(Event::StartRequested), Ok(Action::None));
    assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::None));
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(run.apply(Event::StartRequested), Ok(Action::None));
    assert_eq!(
        run.state(),
        RunState::RecordingStart {
            pending_stop: Some(StopReason::RuntimeFailed),
        }
    );
    assert_eq!(run.apply(Event::InitialRecordStored), Ok(Action::StopWork));
    assert_eq!(run.state(), RunState::Stopping(StopReason::RuntimeFailed));
}

#[test]
fn unrequested_confirmations_are_rejected_without_advancing_the_state() {
    let mut run = RunLifecycle::new();
    for event in [
        Event::InitialRecordStored,
        Event::AccessReady,
        Event::WorkStopped,
        Event::WorkStopFailed,
        Event::FinalRecordStored,
    ] {
        let error = run
            .apply(event)
            .expect_err("unrequested effect must not advance the run");
        assert_eq!(error.state, RunState::Ready);
        assert_eq!(error.event, event);
        assert_eq!(run.state(), RunState::Ready);
    }
}
