#![cfg(feature = "test-support")]
#![forbid(unsafe_code)]

use process_supervisor::{
    ChannelEnd, DriveResult, ProcessExit, ProcessLaunch, ProcessLimits, ProcessStartError,
    ProcessStop, SupervisedProcess,
};
use std::ffi::OsStr;
use std::future::{Future, poll_fn};
use std::path::Path;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

// Reuse the compile-time exclusion idiom from the audit-core type contracts.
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

assert_not_impl!(ProcessLaunch, core::fmt::Debug);
assert_not_impl!(ProcessLaunch, core::fmt::Display);
assert_not_impl!(SupervisedProcess, core::fmt::Debug);
assert_not_impl!(SupervisedProcess, core::fmt::Display);

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("test runtime")
}

fn limits() -> ProcessLimits {
    ProcessLimits {
        execution_timeout: Duration::from_secs(2),
        cleanup_timeout: Duration::from_secs(2),
        stdout_bytes: 4096,
        stderr_bytes: 4096,
    }
}

fn plan(mode: &str) -> ProcessLaunch {
    let binary = Path::new(env!("CARGO_BIN_EXE_supervision-fixture"));
    let mut plan = ProcessLaunch::new(binary, binary.parent().expect("fixture directory"))
        .unwrap_or_else(|_| panic!("test launch plan"));
    plan.argument(OsStr::new(mode)).expect("test mode");
    plan
}

async fn run(mode: &str, input: &[u8], expected: &[u8], limits: ProcessLimits) -> DriveResult {
    let mut owner = SupervisedProcess::spawn(plan(mode), limits, input, expected)
        .unwrap_or_else(|_| panic!("test spawn"));
    let result = owner.drive().await;
    assert!(
        matches!(result, DriveResult::Settled(_)),
        "cleanup must be confirmed: {result:?}"
    );
    result
}

#[test]
fn supervised_child_has_only_required_platform_environment() {
    runtime().block_on(async {
        let report = run("environment", b"", b"environment-ok\0", limits())
            .await
            .report();
        assert!(report.is_success(), "{report:?}");
    });
}

#[test]
fn round_trip_confirms_write_exit_and_both_channels() {
    runtime().block_on(async {
        let report = run("reply", b"ping\0", b"pong\0", limits()).await.report();
        assert!(report.is_success(), "{report:?}");
        assert!(report.write_invoked && report.flush_confirmed && report.stdin_closed);
        assert_eq!(report.accepted_input_bytes, 5);
        assert_eq!(report.stdout.observed_bytes, 5);
        assert_eq!(report.stderr.observed_bytes, 0);
        assert!(!report.kill_requested);
    });
}

#[test]
fn settled_result_survives_elapsed_deadline_and_later_stop() {
    runtime().block_on(async {
        let budget = limits();
        let mut owner = SupervisedProcess::spawn(plan("empty"), budget, b"", b"")
            .unwrap_or_else(|_| panic!("test spawn"));
        let first = owner.drive().await;
        assert!(first.report().is_success(), "{first:?}");
        owner.request_stop();
        assert_eq!(owner.snapshot(), first.report());
        tokio::time::sleep(budget.execution_timeout).await;
        assert_eq!(
            owner.drive().await,
            first,
            "settled facts cannot become a deadline failure"
        );
        assert_eq!(owner.snapshot(), first.report());
    });
}

#[test]
fn split_reply_has_the_same_meaning() {
    runtime().block_on(async {
        assert!(
            run("split", b"ping\0", b"pong\0", limits())
                .await
                .report()
                .is_success()
        );
    });
}

#[test]
fn reply_crosses_scratch_boundaries_at_the_exact_channel_limit() {
    runtime().block_on(async {
        let report = run(
            "large",
            b"ping\0",
            &[b'z'; 2049],
            ProcessLimits {
                stdout_bytes: 2049,
                stderr_bytes: 0,
                ..limits()
            },
        )
        .await
        .report();
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.stdout.observed_bytes, 2049);
        assert_eq!(report.stdout.end, ChannelEnd::Eof);
    });
}

#[test]
fn input_crosses_write_steps_without_duplicate_bytes() {
    runtime().block_on(async {
        let report = run("large-input", &[b'w'; 2049], b"pong\0", limits())
            .await
            .report();
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.accepted_input_bytes, 2049);
    });
}

#[test]
fn empty_exchange_with_zero_channel_limits_is_valid() {
    runtime().block_on(async {
        let report = run(
            "empty",
            b"",
            b"",
            ProcessLimits {
                stdout_bytes: 0,
                stderr_bytes: 0,
                ..limits()
            },
        )
        .await
        .report();
        assert!(report.is_success(), "{report:?}");
        assert!(!report.write_invoked);
    });
}

#[test]
fn zero_exit_without_required_reply_is_rejected() {
    runtime().block_on(async {
        let report = run("silent", b"", b"pong\0", limits()).await.report();
        assert_eq!(report.exit, Some(ProcessExit::Success));
        assert_eq!(report.first_stop, Some(ProcessStop::StdoutMismatch));
        assert!(!report.is_success());
    });
}

#[test]
fn wrong_reply_cannot_pass() {
    runtime().block_on(async {
        let report = run("wrong", b"ping\0", b"pong\0", limits()).await.report();
        assert_eq!(report.first_stop, Some(ProcessStop::StdoutMismatch));
        assert!(!report.stdout_matches && !report.is_success());
    });
}

#[test]
fn prefix_and_extra_bytes_cannot_pass() {
    runtime().block_on(async {
        for mode in ["short", "extra"] {
            let report = run(mode, b"ping\0", b"pong\0", limits()).await.report();
            assert_eq!(report.first_stop, Some(ProcessStop::StdoutMismatch));
            assert!(!report.is_success());
        }
    });
}

#[test]
fn stdout_limit_is_distinct_from_eof() {
    runtime().block_on(async {
        let report = run(
            "stdout-flood",
            b"",
            b"",
            ProcessLimits {
                stdout_bytes: 0,
                ..limits()
            },
        )
        .await
        .report();
        assert_eq!(report.first_stop, Some(ProcessStop::StdoutLimit));
        assert_eq!(report.stdout.end, ChannelEnd::LimitClosed);
        assert_eq!(report.stdout.observed_bytes, 1);
        assert!(!report.is_success());
    });
}

#[test]
fn diagnostic_flood_is_bounded_without_retaining_text() {
    runtime().block_on(async {
        let report = run(
            "stderr-flood",
            b"",
            b"",
            ProcessLimits {
                stderr_bytes: 17,
                ..limits()
            },
        )
        .await
        .report();
        assert_eq!(report.first_stop, Some(ProcessStop::StderrLimit));
        assert_eq!(report.stderr.end, ChannelEnd::LimitClosed);
        assert_eq!(report.stderr.observed_bytes, 18);
        assert!(report.kill_requested && report.exit.is_some());
        assert!(!report.is_success());
    });
}

#[test]
fn deadline_stops_a_blocked_child_independently() {
    runtime().block_on(async {
        let report = run(
            "blocked",
            b"ping\0",
            b"ready\n",
            ProcessLimits {
                execution_timeout: Duration::from_millis(500),
                ..limits()
            },
        )
        .await
        .report();
        assert_eq!(report.first_stop, Some(ProcessStop::Deadline));
        assert_eq!(
            report.stdout.observed_bytes, 6,
            "child reached its blocked loop"
        );
        assert!(report.kill_requested && !report.kill_failed);
        assert_eq!(report.stdout.end, ChannelEnd::Eof);
        assert_eq!(report.stderr.end, ChannelEnd::Eof);
        assert!(!report.is_success());
    });
}

#[test]
fn stop_before_drive_sends_no_input_and_preserves_reason() {
    runtime().block_on(async {
        let mut owner = SupervisedProcess::spawn(plan("blocked"), limits(), b"ping\0", b"ready\n")
            .unwrap_or_else(|_| panic!("test spawn"));
        owner.request_stop();
        owner.request_stop();
        let result = owner.drive().await;
        let report = result.report();
        assert!(matches!(result, DriveResult::Settled(_)), "{result:?}");
        assert_eq!(report.first_stop, Some(ProcessStop::Cancelled));
        assert!(!report.write_invoked);
        assert_eq!(report.accepted_input_bytes, 0);
        let again = owner.drive().await;
        assert_eq!(again, result);
    });
}

#[test]
fn cancelling_drive_retains_owner_and_write_offset() {
    runtime().block_on(async {
        let mut owner = SupervisedProcess::spawn(plan("reply"), limits(), b"ping\0", b"pong\0")
            .unwrap_or_else(|_| panic!("test spawn"));
        {
            let mut first = pin!(owner.drive());
            poll_fn(|cx| {
                assert!(first.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        let interim = owner.snapshot();
        assert!(interim.write_invoked);
        assert!(interim.accepted_input_bytes <= 5);
        assert!(!interim.stdin_closed, "flush has not yet been polled");
        let report = owner.drive().await.report();
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.accepted_input_bytes, 5, "command was not resent");
    });
}

#[test]
fn nonzero_exit_is_not_a_success() {
    runtime().block_on(async {
        let report = run("failure", b"", b"", limits()).await.report();
        assert_eq!(report.exit, Some(ProcessExit::Code(7)));
        assert_eq!(report.first_stop, Some(ProcessStop::ExitUnsuccessful));
        assert!(!report.is_success());
    });
}

#[test]
fn invalid_budgets_and_oversize_exchange_are_rejected_before_spawn() {
    runtime().block_on(async {
        for invalid in [
            ProcessLimits {
                execution_timeout: Duration::ZERO,
                ..limits()
            },
            ProcessLimits {
                cleanup_timeout: Duration::from_secs(61),
                ..limits()
            },
            ProcessLimits {
                stdout_bytes: 1_048_577,
                ..limits()
            },
        ] {
            assert!(matches!(
                SupervisedProcess::spawn(plan("blocked"), invalid, b"", b""),
                Err(ProcessStartError::InvalidLimits)
            ));
        }
        assert!(matches!(
            SupervisedProcess::spawn(plan("blocked"), limits(), &[0; 8193], b""),
            Err(ProcessStartError::ExchangeTooLarge)
        ));
    });
}

#[test]
fn missing_executable_has_a_fixed_error_without_path_text() {
    runtime().block_on(async {
        let binary = Path::new(env!("CARGO_BIN_EXE_supervision-fixture"));
        let missing = binary.with_file_name("missing-supervision-fixture.exe");
        let launch = ProcessLaunch::new(&missing, binary.parent().expect("test directory"))
            .unwrap_or_else(|_| panic!("absolute test path"));
        assert!(matches!(
            SupervisedProcess::spawn(launch, limits(), b"", b""),
            Err(ProcessStartError::SpawnFailed)
        ));
    });
}

#[test]
fn plan_rejects_relative_paths_and_limits_arguments() {
    let binary = Path::new(env!("CARGO_BIN_EXE_supervision-fixture"));
    assert!(matches!(
        ProcessLaunch::new(Path::new("relative.exe"), binary.parent().unwrap()),
        Err(ProcessStartError::InvalidPath)
    ));
    let mut launch = plan("empty");
    for _ in 1..16 {
        launch
            .argument(OsStr::new(""))
            .expect("argument within count");
    }
    assert_eq!(
        launch.argument(OsStr::new("")),
        Err(ProcessStartError::ArgumentsTooLarge)
    );
}

#[test]
fn success_requires_independent_end_and_flush_facts() {
    runtime().block_on(async {
        let actual = run("reply", b"ping\0", b"pong\0", limits()).await.report();
        assert!(actual.is_success());
        let mut projections = [actual; 5];
        projections[0].exit = None;
        projections[1].stdout.end = ChannelEnd::Open;
        projections[2].stderr.end = ChannelEnd::Open;
        projections[3].flush_confirmed = false;
        projections[4].stdout_matches = false;
        for report in projections {
            assert!(!report.is_success());
        }
    });
}
