use audit_core::lifecycle::{
    CleanupStatus, FinalRecordSnapshot, LifecycleAction as Action, LifecycleEvent as Event,
    RunCompletion, RunLifecycle, RunState, StopReason, TerminationFacts, TerminationIssues,
};

const NO_ISSUES: TerminationIssues = TerminationIssues {
    runtime_failed: false,
    access_unavailable: false,
    limit_reached: false,
};
const RUNTIME_FAILURE: TerminationIssues = TerminationIssues {
    runtime_failed: true,
    ..NO_ISSUES
};
const ACCESS_LOSS: TerminationIssues = TerminationIssues {
    access_unavailable: true,
    ..NO_ISSUES
};
const LIMIT_REACHED: TerminationIssues = TerminationIssues {
    limit_reached: true,
    ..NO_ISSUES
};
const ALL_ISSUES: TerminationIssues = TerminationIssues {
    runtime_failed: true,
    access_unavailable: true,
    limit_reached: true,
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
    RunCompletion {
        reason,
        cleanup,
        issues: NO_ISSUES,
    }
}

fn facts(reason: StopReason, issues: TerminationIssues) -> TerminationFacts {
    TerminationFacts { reason, issues }
}

fn record_action(action: Action) -> FinalRecordSnapshot {
    match action {
        Action::PersistFinalRecord(snapshot) => snapshot,
        _ => panic!("expected one final record snapshot"),
    }
}

fn record_end(run: &mut RunLifecycle, event: Event) -> FinalRecordSnapshot {
    record_action(
        run.apply(event)
            .expect("cleanup must request the final record"),
    )
}

#[test]
fn effects_follow_the_persist_access_discover_stop_persist_order() {
    let mut run = RunLifecycle::new();
    assert_eq!(run.state(), RunState::Ready);
    enter_discovery(&mut run);
    assert_eq!(run.state(), RunState::Discovering);
    assert_eq!(run.apply(Event::DiscoveryCompleted), Ok(Action::StopWork));
    let snapshot = record_end(&mut run, Event::WorkStopped);
    assert_eq!(
        snapshot.completion(),
        completion(StopReason::DiscoveryCompleted, CleanupStatus::Confirmed)
    );
    assert_eq!(
        run.apply(Event::FinalRecordStored(snapshot)),
        Ok(Action::None)
    );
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
        RunState::Stopping(facts(StopReason::AccessUnavailable, ACCESS_LOSS))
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
    assert_eq!(
        run.state(),
        RunState::Stopping(facts(StopReason::Requested, NO_ISSUES))
    );
    assert!(run.apply(Event::AccessReady).is_err());

    let mut failed = RunLifecycle::new();
    record_start(&mut failed);
    assert_eq!(failed.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(failed.apply(Event::InitialRecordFailed), Ok(Action::None));
    assert_eq!(
        failed.state(),
        RunState::InitialRecordFailed {
            pending_stop: Some(facts(StopReason::Requested, NO_ISSUES)),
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
    let snapshot = record_end(&mut run, Event::WorkStopped);
    assert!(run.apply(Event::AccessReady).is_err());
    assert_eq!(
        run.apply(Event::FinalRecordStored(snapshot)),
        Ok(Action::None)
    );
    let final_state = run.state();
    assert!(run.apply(Event::AccessReady).is_err());
    assert_eq!(run.state(), final_state);
}

#[test]
fn all_selected_ending_causes_use_the_same_stop_and_record_path() {
    let causes = [
        (
            Event::DiscoveryCompleted,
            StopReason::DiscoveryCompleted,
            NO_ISSUES,
        ),
        (Event::StopRequested, StopReason::Requested, NO_ISSUES),
        (Event::LimitReached, StopReason::LimitReached, LIMIT_REACHED),
        (
            Event::AccessUnavailable,
            StopReason::AccessUnavailable,
            ACCESS_LOSS,
        ),
        (
            Event::RuntimeFailed,
            StopReason::RuntimeFailed,
            RUNTIME_FAILURE,
        ),
    ];
    for (event, reason, issues) in causes {
        let mut run = RunLifecycle::new();
        enter_discovery(&mut run);
        assert_eq!(run.apply(event), Ok(Action::StopWork));
        assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
        let snapshot = record_end(&mut run, Event::WorkStopped);
        let expected = RunCompletion {
            issues,
            ..completion(reason, CleanupStatus::Confirmed)
        };
        assert_eq!(snapshot.completion(), expected);
        assert_eq!(
            run.apply(Event::FinalRecordStored(snapshot)),
            Ok(Action::None)
        );
        assert_eq!(run.state(), RunState::Finished(expected));
    }
}

#[test]
fn unconfirmed_cleanup_is_preserved_even_when_the_final_record_succeeds() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::StopWork));
    let snapshot = record_end(&mut run, Event::WorkStopFailed);
    let expected = completion(StopReason::Requested, CleanupStatus::Unconfirmed);
    assert_eq!(snapshot.completion(), expected);
    assert_eq!(
        run.state(),
        RunState::RecordingEnd {
            current: expected,
            pending: snapshot
        }
    );
    assert_eq!(
        run.apply(Event::FinalRecordStored(snapshot)),
        Ok(Action::None)
    );
    assert_eq!(run.state(), RunState::Finished(expected));
}

#[test]
fn failed_final_write_preserves_completion_facts_without_claiming_persistence() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::LimitReached), Ok(Action::StopWork));
    let snapshot = record_end(&mut run, Event::WorkStopped);
    assert_eq!(
        run.apply(Event::FinalRecordFailed(snapshot)),
        Ok(Action::None)
    );
    let expected = RunState::FinalRecordFailed(RunCompletion {
        issues: LIMIT_REACHED,
        ..completion(StopReason::LimitReached, CleanupStatus::Confirmed)
    });
    assert_eq!(run.state(), expected);
    assert!(run.apply(Event::FinalRecordStored(snapshot)).is_err());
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
            pending_stop: Some(facts(StopReason::RuntimeFailed, RUNTIME_FAILURE)),
        }
    );
    assert_eq!(run.apply(Event::InitialRecordStored), Ok(Action::StopWork));
    assert_eq!(
        run.state(),
        RunState::Stopping(facts(StopReason::RuntimeFailed, RUNTIME_FAILURE))
    );
}

#[test]
fn unrequested_confirmations_are_rejected_without_advancing_the_state() {
    let mut run = RunLifecycle::new();
    for event in [
        Event::InitialRecordStored,
        Event::AccessReady,
        Event::WorkStopped,
        Event::WorkStopFailed,
    ] {
        let error = run
            .apply(event)
            .expect_err("unrequested effect must not advance the run");
        assert_eq!(error.state, RunState::Ready);
        assert_eq!(error.event, event);
        assert_eq!(run.state(), RunState::Ready);
    }
}

#[test]
fn late_runtime_failure_is_not_reported_as_clean_completion() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::DiscoveryCompleted), Ok(Action::StopWork));
    assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::None));
    let snapshot = record_end(&mut run, Event::WorkStopped);
    assert_eq!(
        run.apply(Event::FinalRecordStored(snapshot)),
        Ok(Action::None)
    );
    assert_ne!(
        run.state(),
        RunState::Finished(completion(
            StopReason::DiscoveryCompleted,
            CleanupStatus::Confirmed,
        )),
        "a runtime failure must not look like a clean completion"
    );
}

#[test]
fn initial_write_preserves_faults_after_a_pending_stop_on_success_and_failure() {
    for initial_write_succeeds in [true, false] {
        let mut run = RunLifecycle::new();
        record_start(&mut run);
        assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
        assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::None));
        assert_eq!(run.apply(Event::LimitReached), Ok(Action::None));
        let expected = facts(
            StopReason::Requested,
            TerminationIssues {
                runtime_failed: true,
                limit_reached: true,
                ..NO_ISSUES
            },
        );
        assert_eq!(
            run.state(),
            RunState::RecordingStart {
                pending_stop: Some(expected)
            }
        );
        if initial_write_succeeds {
            assert_eq!(run.apply(Event::InitialRecordStored), Ok(Action::StopWork));
            assert_eq!(run.state(), RunState::Stopping(expected));
            let snapshot = record_end(&mut run, Event::WorkStopped);
            assert_eq!(snapshot.completion().issues, expected.issues);
            assert_eq!(snapshot.completion().reason, StopReason::Requested);
        } else {
            assert_eq!(run.apply(Event::InitialRecordFailed), Ok(Action::None));
            assert_eq!(
                run.state(),
                RunState::InitialRecordFailed {
                    pending_stop: Some(expected)
                }
            );
        }
    }
}

#[test]
fn ending_conditions_accumulate_without_replacing_the_first_reason() {
    let first_conditions = [
        (Event::StopRequested, StopReason::Requested),
        (Event::DiscoveryCompleted, StopReason::DiscoveryCompleted),
        (Event::RuntimeFailed, StopReason::RuntimeFailed),
        (Event::AccessUnavailable, StopReason::AccessUnavailable),
        (Event::LimitReached, StopReason::LimitReached),
    ];
    for (first_event, first_reason) in first_conditions {
        let mut run = RunLifecycle::new();
        enter_discovery(&mut run);
        assert_eq!(run.apply(first_event), Ok(Action::StopWork));
        for event in [
            Event::RuntimeFailed,
            Event::AccessUnavailable,
            Event::LimitReached,
            Event::DiscoveryCompleted,
            Event::StopRequested,
        ] {
            assert_eq!(run.apply(event), Ok(Action::None));
        }
        assert_eq!(
            run.state(),
            RunState::Stopping(facts(first_reason, ALL_ISSUES))
        );
        let snapshot = record_end(&mut run, Event::WorkStopFailed);
        let expected = RunCompletion {
            reason: first_reason,
            cleanup: CleanupStatus::Unconfirmed,
            issues: ALL_ISSUES,
        };
        assert_eq!(snapshot.completion(), expected);
        assert_eq!(
            run.apply(Event::FinalRecordStored(snapshot)),
            Ok(Action::None)
        );
        assert_eq!(run.state(), RunState::Finished(expected));
    }
}

#[test]
fn a_write_in_flight_cannot_confirm_newer_completion_facts() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::DiscoveryCompleted), Ok(Action::StopWork));
    let first = record_end(&mut run, Event::WorkStopped);
    let clean = completion(StopReason::DiscoveryCompleted, CleanupStatus::Confirmed);
    assert_eq!(first.completion(), clean);
    assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::None));
    let updated = RunCompletion {
        issues: RUNTIME_FAILURE,
        ..clean
    };
    assert_eq!(
        run.state(),
        RunState::RecordingEnd {
            current: updated,
            pending: first
        }
    );
    assert_eq!(
        first.completion(),
        clean,
        "the writer's payload must remain immutable"
    );

    let second = record_action(run.apply(Event::FinalRecordStored(first)).unwrap());
    assert_ne!(first, second);
    assert_eq!(second.completion(), updated);
    assert_eq!(
        run.state(),
        RunState::RecordingEnd {
            current: updated,
            pending: second
        }
    );
    assert_eq!(
        run.apply(Event::FinalRecordStored(second)),
        Ok(Action::None)
    );
    assert_eq!(run.state(), RunState::Finished(updated));
}

#[test]
fn stale_success_and_failure_cannot_resolve_a_newer_snapshot() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::StopWork));
    let first = record_end(&mut run, Event::WorkStopped);
    assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::None));
    let second = record_action(run.apply(Event::FinalRecordStored(first)).unwrap());
    let before = run.state();
    for event in [
        Event::FinalRecordStored(first),
        Event::FinalRecordFailed(first),
    ] {
        let error = run
            .apply(event)
            .expect_err("stale acknowledgements must be rejected");
        assert_eq!(error.state, before);
        assert_eq!(error.event, event);
        assert_eq!(run.state(), before);
    }
    assert_eq!(
        run.apply(Event::FinalRecordStored(second)),
        Ok(Action::None)
    );
}

#[test]
fn a_failed_write_preserves_facts_that_arrived_while_it_was_pending() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::StopWork));
    let snapshot = record_end(&mut run, Event::WorkStopped);
    assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::None));
    assert_eq!(run.apply(Event::AccessUnavailable), Ok(Action::None));
    assert_eq!(
        run.apply(Event::FinalRecordFailed(snapshot)),
        Ok(Action::None)
    );
    let expected = RunState::FinalRecordFailed(RunCompletion {
        issues: TerminationIssues {
            runtime_failed: true,
            access_unavailable: true,
            ..NO_ISSUES
        },
        ..completion(StopReason::Requested, CleanupStatus::Confirmed)
    });
    assert_eq!(run.state(), expected);
    assert!(run.apply(Event::FinalRecordStored(snapshot)).is_err());
    assert_eq!(run.state(), expected);
}

#[test]
fn duplicate_conditions_do_not_request_another_final_write() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::StopWork));
    let snapshot = record_end(&mut run, Event::WorkStopped);
    let before = run.state();
    for _ in 0..10 {
        assert_eq!(run.apply(Event::RuntimeFailed), Ok(Action::None));
        assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
        assert_eq!(run.apply(Event::StartRequested), Ok(Action::None));
        assert_eq!(run.state(), before);
    }
    assert_eq!(
        run.apply(Event::FinalRecordStored(snapshot)),
        Ok(Action::None)
    );
    assert_eq!(run.state(), RunState::Finished(snapshot.completion()));
}

#[test]
fn each_distinct_issue_requires_at_most_one_additional_snapshot() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::StopWork));
    let mut pending = record_end(&mut run, Event::WorkStopped);
    let clean = completion(StopReason::Requested, CleanupStatus::Confirmed);
    assert_eq!(pending.completion(), clean);
    let expected_steps = [
        (Event::RuntimeFailed, RUNTIME_FAILURE),
        (
            Event::AccessUnavailable,
            TerminationIssues {
                runtime_failed: true,
                access_unavailable: true,
                ..NO_ISSUES
            },
        ),
        (Event::LimitReached, ALL_ISSUES),
    ];
    let mut writes = vec![pending.completion()];
    for (event, expected_issues) in expected_steps {
        assert_eq!(run.apply(event), Ok(Action::None));
        let next = record_action(run.apply(Event::FinalRecordStored(pending)).unwrap());
        assert_eq!(
            next.completion(),
            RunCompletion {
                issues: expected_issues,
                ..clean
            }
        );
        writes.push(next.completion());
        pending = next;
    }
    for event in [
        Event::RuntimeFailed,
        Event::AccessUnavailable,
        Event::LimitReached,
    ] {
        assert_eq!(run.apply(event), Ok(Action::None));
    }
    assert_eq!(
        run.apply(Event::FinalRecordStored(pending)),
        Ok(Action::None)
    );
    assert_eq!(writes.len(), 4);
    assert_eq!(run.state(), RunState::Finished(*writes.last().unwrap()));
}

#[test]
fn terminal_states_reject_new_facts_and_do_not_revive_work() {
    let mut run = RunLifecycle::new();
    enter_discovery(&mut run);
    assert_eq!(run.apply(Event::DiscoveryCompleted), Ok(Action::StopWork));
    let snapshot = record_end(&mut run, Event::WorkStopped);
    assert_eq!(
        run.apply(Event::FinalRecordStored(snapshot)),
        Ok(Action::None)
    );
    let finished = run.state();
    for event in [
        Event::RuntimeFailed,
        Event::AccessUnavailable,
        Event::LimitReached,
        Event::FinalRecordStored(snapshot),
        Event::FinalRecordFailed(snapshot),
    ] {
        assert!(run.apply(event).is_err());
        assert_eq!(run.state(), finished);
    }
    assert_eq!(run.apply(Event::StartRequested), Ok(Action::None));
    assert_eq!(run.apply(Event::StopRequested), Ok(Action::None));
    assert_eq!(run.state(), finished);
}

#[test]
fn final_acknowledgements_require_a_pending_write() {
    let mut writer = RunLifecycle::new();
    enter_discovery(&mut writer);
    assert_eq!(
        writer.apply(Event::DiscoveryCompleted),
        Ok(Action::StopWork)
    );
    let snapshot = record_end(&mut writer, Event::WorkStopped);

    for stage in 0..5 {
        let mut run = RunLifecycle::new();
        if stage >= 1 {
            record_start(&mut run);
        }
        if stage >= 2 {
            assert_eq!(
                run.apply(Event::InitialRecordStored),
                Ok(Action::EstablishAccess)
            );
        }
        if stage >= 3 {
            assert_eq!(run.apply(Event::AccessReady), Ok(Action::Discover));
        }
        if stage >= 4 {
            assert_eq!(run.apply(Event::StopRequested), Ok(Action::StopWork));
        }
        let before = run.state();
        for event in [
            Event::FinalRecordStored(snapshot),
            Event::FinalRecordFailed(snapshot),
        ] {
            let error = run.apply(event).expect_err("a final write must be pending");
            assert_eq!(error.state, before);
            assert_eq!(error.event, event);
            assert_eq!(run.state(), before);
        }
    }
}
