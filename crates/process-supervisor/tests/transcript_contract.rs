#![cfg(feature = "test-support")]
#![forbid(unsafe_code)]

use process_supervisor::{
    DriveResult, InputGateState, InputStart, ProcessExchange, ProcessLaunch, ProcessLimits,
    ProcessStartError, ProcessStop, SupervisedProcess,
};
use std::ffi::OsStr;
use std::future::{Future, poll_fn};
use std::path::Path;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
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
    let executable = Path::new(env!("CARGO_BIN_EXE_transcript-fixture"));
    let mut plan = ProcessLaunch::new(executable, executable.parent().unwrap()).unwrap();
    plan.argument(OsStr::new(mode)).unwrap();
    plan
}
fn exchange(witness: Option<&[u8]>) -> ProcessExchange<'_> {
    ProcessExchange {
        input: b"A\0B\0",
        expected_stdout: b"ONE\0TWO\0",
        diagnostic_witness: witness,
        input_start: InputStart::AfterStdoutSteps {
            first_stdout_bytes: 4,
            first_input_bytes: 2,
        },
    }
}
async fn finish(owner: &mut SupervisedProcess) -> process_supervisor::ProcessReport {
    let result = owner.drive().await;
    assert!(matches!(result, DriveResult::Settled(_)), "{result:?}");
    result.report()
}

#[test]
fn two_steps_share_stdin_and_require_final_flush_and_eof() {
    runtime().block_on(async {
        for mode in ["two", "split"] {
            let mut owner =
                SupervisedProcess::spawn_exchange(plan(mode), limits(), exchange(Some(b"OK2\n")))
                    .unwrap();
            let report = finish(&mut owner).await;
            assert!(report.is_success(), "{mode}: {report:?}");
            assert_eq!(report.input_gate, InputGateState::SecondOpened);
            assert_eq!(report.accepted_input_bytes, 4);
            for gate in [InputGateState::FirstOpened, InputGateState::WaitingSecond] {
                let mut incomplete = report;
                incomplete.input_gate = gate;
                assert!(
                    !incomplete.is_success(),
                    "an intermediate gate cannot be success"
                );
            }
        }
    });
}

#[test]
fn invalid_step_boundaries_are_rejected_before_spawning() {
    runtime().block_on(async {
        for (output, input) in [
            (0, 2),
            (4, 0),
            (8, 2),
            (4, 4),
            (usize::MAX, 2),
            (4, usize::MAX),
        ] {
            let mut exchange = exchange(None);
            exchange.input_start = InputStart::AfterStdoutSteps {
                first_stdout_bytes: output,
                first_input_bytes: input,
            };
            assert!(matches!(
                SupervisedProcess::spawn_exchange(plan("two"), limits(), exchange),
                Err(ProcessStartError::InvalidLimits)
            ));
        }
    });
}

#[test]
fn second_step_cannot_follow_incorrect_or_truncated_stdout() {
    runtime().block_on(async {
        for mode in ["wrong", "partial"] {
            let mut owner =
                SupervisedProcess::spawn_exchange(plan(mode), limits(), exchange(None)).unwrap();
            let report = finish(&mut owner).await;
            assert_eq!(
                report.first_stop,
                Some(ProcessStop::StdoutMismatch),
                "{report:?}"
            );
            assert_eq!(report.accepted_input_bytes, 2);
            assert!(!report.is_success());
        }
    });
}

#[test]
fn stop_between_steps_never_sends_remaining_input() {
    runtime().block_on(async {
        let mut owner =
            SupervisedProcess::spawn_exchange(plan("between"), limits(), exchange(None)).unwrap();
        poll_fn(|cx| {
            let state = {
                let result = pin!(owner.drive()).poll(cx);
                (result, owner.snapshot())
            };
            assert!(
                matches!(state.0, Poll::Pending),
                "peer must wait for the second input"
            );
            if state.1.stderr.observed_bytes == 8 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        owner.request_stop();
        let report = finish(&mut owner).await;
        assert_eq!(report.first_stop, Some(ProcessStop::Cancelled));
        assert_eq!(report.accepted_input_bytes, 2);
        assert!(report.flush_confirmed && report.stdin_closed && !report.input_complete);
    });
}

#[test]
fn missing_second_prefix_uses_the_original_execution_deadline() {
    runtime().block_on(async {
        let mut owner =
            SupervisedProcess::spawn_exchange(plan("no-second"), limits(), exchange(None)).unwrap();
        let report = finish(&mut owner).await;
        assert_eq!(report.first_stop, Some(ProcessStop::Deadline));
        assert_eq!(report.accepted_input_bytes, 2);
        assert_eq!(report.input_gate, InputGateState::WaitingSecond);
        assert!(!report.input_complete && report.stdin_closed);
    });
}

#[test]
fn both_steps_cross_scratch_boundaries_without_duplicate_input() {
    runtime().block_on(async {
        let input = [vec![b'a'; 1025], vec![b'b'; 1025]].concat();
        let expected = [vec![b'x'; 1025], vec![b'y'; 1025]].concat();
        let mut owner = SupervisedProcess::spawn_exchange(
            plan("large"),
            limits(),
            ProcessExchange {
                input: &input,
                expected_stdout: &expected,
                diagnostic_witness: Some(b"OK2\n"),
                input_start: InputStart::AfterStdoutSteps {
                    first_stdout_bytes: 1025,
                    first_input_bytes: 1025,
                },
            },
        )
        .unwrap();
        let report = finish(&mut owner).await;
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.accepted_input_bytes, 2050);
    });
}
