#![cfg(feature = "test-support")]
#![forbid(unsafe_code)]

use process_supervisor::{
    ChannelEnd, DiagnosticWitnessState, DriveResult, ProcessExit, ProcessLaunch, ProcessLimits,
    ProcessReport, ProcessStartError, ProcessStop, SupervisedProcess,
};
use process_supervisor::{InputGateState, InputStart, ProcessExchange};
use std::ffi::OsStr;
use std::future::{Future, poll_fn};
use std::path::Path;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

macro_rules! assert_not_impl {
    ($bound:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            struct Implemented;
            impl<T: ?Sized + $bound> AmbiguousIfImplemented<Implemented> for T {}
            let _ = <ProcessExchange<'static> as AmbiguousIfImplemented<_>>::check;
        };
    };
}
assert_not_impl!(core::fmt::Debug);
assert_not_impl!(core::fmt::Display);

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
    let path = Path::new(env!("CARGO_BIN_EXE_supervision-fixture"));
    let mut launch =
        ProcessLaunch::new(path, path.parent().unwrap()).unwrap_or_else(|_| panic!("test plan"));
    launch.argument(OsStr::new(mode)).expect("fixture mode");
    launch
}
async fn witness(mode: &str, expected: &[u8], budget: ProcessLimits) -> ProcessReport {
    let mut owner = SupervisedProcess::spawn_with_diagnostic_witness(
        plan(mode),
        budget,
        b"ping\0",
        b"pong\0",
        expected,
    )
    .unwrap_or_else(|_| panic!("test spawn"));
    let result = owner.drive().await;
    assert!(matches!(result, DriveResult::Settled(_)), "{result:?}");
    result.report()
}

#[test]
fn exact_witness_requires_eof_and_all_process_facts() {
    runtime().block_on(async {
        let report = witness("diagnostic-ok", b"OK 1\n", limits()).await;
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.diagnostic_witness, DiagnosticWitnessState::Matched);
        assert_eq!(report.stderr.end, ChannelEnd::Eof);
        let mut pending = report;
        pending.diagnostic_witness = DiagnosticWitnessState::Pending;
        assert!(!pending.is_success());
        pending.diagnostic_witness = DiagnosticWitnessState::Rejected;
        assert!(!pending.is_success());
    });
}

#[test]
fn zero_exit_without_required_witness_is_rejected() {
    runtime().block_on(async {
        let report = witness("diagnostic-missing", b"OK 1\n", limits()).await;
        assert!(
            !report.is_success(),
            "missing witness must never pass: {report:?}"
        );
        assert_eq!(report.exit, Some(ProcessExit::Success));
        assert_eq!(report.first_stop, Some(ProcessStop::StderrMismatch));
        assert_eq!(report.diagnostic_witness, DiagnosticWitnessState::Rejected);
    });
}

#[test]
fn incorrect_prefix_and_extra_diagnostics_cannot_pass() {
    runtime().block_on(async {
        for mode in ["diagnostic-wrong", "diagnostic-prefix", "diagnostic-extra"] {
            let report = witness(mode, b"OK 1\n", limits()).await;
            assert!(!report.is_success());
            assert_eq!(report.first_stop, Some(ProcessStop::StderrMismatch));
            assert_eq!(report.diagnostic_witness, DiagnosticWitnessState::Rejected);
        }
    });
}

#[test]
fn default_discard_keeps_its_existing_meaning() {
    runtime().block_on(async {
        let mut owner =
            SupervisedProcess::spawn(plan("diagnostic-wrong"), limits(), b"ping\0", b"pong\0")
                .unwrap_or_else(|_| panic!("test spawn"));
        let report = owner.drive().await.report();
        assert!(report.is_success(), "{report:?}");
        assert_eq!(
            report.diagnostic_witness,
            DiagnosticWitnessState::NotRequested
        );
        assert_eq!(report.stderr.observed_bytes, 5);
    });
}

#[test]
fn explicit_empty_witness_means_empty_diagnostics() {
    runtime().block_on(async {
        assert!(witness("reply", b"", limits()).await.is_success());
        let report = witness("diagnostic-ok", b"", limits()).await;
        assert_eq!(report.first_stop, Some(ProcessStop::StderrMismatch));
        assert!(!report.is_success());
    });
}

#[test]
fn witness_crosses_scratch_boundaries_at_exact_limit() {
    runtime().block_on(async {
        let report = witness(
            "diagnostic-large",
            &[b'z'; 2049],
            ProcessLimits {
                stderr_bytes: 2049,
                ..limits()
            },
        )
        .await;
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.stderr.observed_bytes, 2049);
    });
}

#[test]
fn diagnostic_limit_is_not_a_matching_eof() {
    runtime().block_on(async {
        let report = witness(
            "diagnostic-extra",
            b"OK 1\n",
            ProcessLimits {
                stderr_bytes: 5,
                ..limits()
            },
        )
        .await;
        assert_eq!(report.first_stop, Some(ProcessStop::StderrLimit));
        assert_eq!(report.stderr.end, ChannelEnd::LimitClosed);
        assert_eq!(report.stderr.observed_bytes, 6);
        assert_eq!(report.diagnostic_witness, DiagnosticWitnessState::Rejected);
        assert!(!report.is_success());
    });
}

#[test]
fn invalid_witness_is_rejected_before_spawn() {
    runtime().block_on(async {
        assert!(matches!(
            SupervisedProcess::spawn_with_diagnostic_witness(
                plan("blocked"),
                limits(),
                b"",
                b"",
                &[0; 8193]
            ),
            Err(ProcessStartError::ExchangeTooLarge)
        ));
        assert!(matches!(
            SupervisedProcess::spawn_with_diagnostic_witness(
                plan("blocked"),
                ProcessLimits {
                    stderr_bytes: 4,
                    ..limits()
                },
                b"",
                b"",
                b"OK 1\n"
            ),
            Err(ProcessStartError::InvalidLimits)
        ));
    });
}

#[test]
fn cancelling_drive_keeps_the_required_witness() {
    runtime().block_on(async {
        let mut owner = SupervisedProcess::spawn_with_diagnostic_witness(
            plan("diagnostic-ok"),
            limits(),
            b"ping\0",
            b"pong\0",
            b"OK 1\n",
        )
        .unwrap_or_else(|_| panic!("test spawn"));
        assert_eq!(
            owner.snapshot().diagnostic_witness,
            DiagnosticWitnessState::Pending
        );
        {
            let mut drive = pin!(owner.drive());
            poll_fn(|cx| {
                assert!(drive.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        let report = owner.drive().await.report();
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.diagnostic_witness, DiagnosticWitnessState::Matched);
        assert_eq!(report.accepted_input_bytes, 5);
    });
}

#[test]
fn gate_waits_for_the_request_before_input_submission() {
    runtime().block_on(async {
        let mut owner = SupervisedProcess::spawn_exchange(
            plan("request-first"),
            limits(),
            ProcessExchange {
                input: b"ping\0",
                expected_stdout: b"ready\n",
                diagnostic_witness: Some(b"OK 1\n"),
                input_start: InputStart::AfterExpectedStdout,
            },
        )
        .unwrap_or_else(|_| panic!("test spawn"));
        assert_eq!(owner.snapshot().input_gate, InputGateState::Waiting);
        {
            let mut drive = pin!(owner.drive());
            poll_fn(|cx| {
                assert!(drive.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert!(
            !owner.snapshot().write_invoked,
            "the first poll must observe before submitting"
        );
        let report = owner.drive().await.report();
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.input_gate, InputGateState::Opened);
    });
}

#[test]
fn mismatch_or_stop_before_gate_opens_never_submits_input() {
    runtime().block_on(async {
        for stop in [false, true] {
            let mut owner = SupervisedProcess::spawn_exchange(
                plan("request-wrong"),
                limits(),
                ProcessExchange {
                    input: b"ping\0",
                    expected_stdout: b"ready\n",
                    diagnostic_witness: Some(b"OK 1\n"),
                    input_start: InputStart::AfterExpectedStdout,
                },
            )
            .unwrap_or_else(|_| panic!("test spawn"));
            if stop {
                owner.request_stop();
            }
            let result = owner.drive().await;
            assert!(matches!(result, DriveResult::Settled(_)), "{result:?}");
            let report = result.report();
            assert_eq!(
                report.first_stop,
                Some(if stop {
                    ProcessStop::Cancelled
                } else {
                    ProcessStop::StdoutMismatch
                })
            );
            assert!(!report.write_invoked && report.stdin_closed);
            assert_eq!(report.accepted_input_bytes, 0);
            assert_eq!(report.input_gate, InputGateState::Waiting);
        }
    });
}

#[test]
fn empty_expected_prefix_opens_without_waiting_for_eof() {
    runtime().block_on(async {
        let mut owner = SupervisedProcess::spawn_exchange(
            plan("empty"),
            limits(),
            ProcessExchange {
                input: b"",
                expected_stdout: b"",
                diagnostic_witness: Some(b""),
                input_start: InputStart::AfterExpectedStdout,
            },
        )
        .unwrap_or_else(|_| panic!("test spawn"));
        assert_eq!(owner.snapshot().input_gate, InputGateState::Opened);
        let report = owner.drive().await.report();
        assert!(report.is_success(), "{report:?}");
        assert!(!report.write_invoked);
    });
}
