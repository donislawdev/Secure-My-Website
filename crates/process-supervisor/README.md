# Process supervisor

An internal adapter for one trusted process and one bounded byte exchange. It has no dependency on `audit-core` and performs no audit or browser operations.

`ProcessLaunch` requires an absolute executable and working directory. It clears inherited environment variables, uses structured arguments and creates three private pipes. Windows launches require an `.exe` and use `CREATE_NO_WINDOW`. These checks do not verify binary provenance, filesystem locality, permissions or sandboxing. Only a trusted caller may construct a launch plan. Launching a shell through an executable is outside this contract.

`SupervisedProcess::spawn` requires a driven Tokio runtime with I/O and time enabled. The synchronous OS spawn operation is outside the interruptible deadline guarantee. A startup error does not establish that every possible OS startup failure was free of side effects. Do not automatically retry it.

The owner retains its process, input, expected output and ports. `drive(&mut self)` can be cancelled and resumed without resending accepted bytes or restarting deadlines. `request_stop` preserves the first reason and stops further input submission. Cleanup still polls an outstanding input flush, reads bounded output and waits for the actual process exit. Later I/O failures remain visible in the report.

`spawn_exchange` accepts one bounded `ProcessExchange`. With `InputStart::AfterExpectedStdout`, the owner waits for the entire exact stdout prefix before submitting input. It does not wait for stdout EOF before replying. Later extra output still rejects the exchange. The report distinguishes a waiting gate from an opened gate. STOP before opening it closes input without submitting the command. This is a finite exchange, not a persistent protocol session.

An optional diagnostic witness requires exact stderr bytes followed by EOF. `spawn_with_diagnostic_witness` provides this with immediate input. Missing, changed, truncated or extra diagnostics reject the witness even when the process exits successfully. The report distinguishes `NotRequested`, `Pending`, `Matched` and `Rejected`. No diagnostic bytes are logged, parsed or returned. The trusted caller provides the bounded expectation before spawning. This checks the transcript of the owned peer and does not authenticate an arbitrary program or prove an audit finding. Default `spawn` keeps its discard policy.

`DriveResult::Settled` means all owned operations have reached terminal observations. Later drive or stop calls preserve that result, even after the original deadline. Only `ProcessReport::is_success()` checks successful exit, exact output, input completion, flush and both EOFs. A local close at a channel limit is distinct from EOF. Neither accepted input bytes nor a flush confirms that the child performed the requested operation.

`DriveResult::Unconfirmed` leaves unfinished ownership in the same object. Keep both the owner and its runtime alive, stop admission of replacement processes, and collect late observations through that owner. Another drive does not extend deadlines. Dropping the owner requests emergency termination through Tokio's `kill_on_drop`, which does not prove exit or reaping. There is no higher-level quarantine coordinator yet.

On Windows Tokio uses blocking tasks for child pipes. In particular, write acceptance can precede the native write. This adapter waits for flush instead of treating acceptance or shutdown as completion. It does not guarantee cancellation of an unresponsive OS operation, bounded runtime destruction or termination of descendants. One limited chunk per port is handled on each poll to let deadlines progress during floods. Caller code must continue driving the runtime, independently of the child and UI.

Input and expected output are each limited to 8192 bytes. Each read scratch buffer has 1024 bytes. Limits also bound arguments, channel byte counts and time. Raw protocol and diagnostic bytes are not returned, logged or formatted. These bounds do not specify total runtime, child, kernel or application memory. Buffer clearing is not a secure-erasure guarantee.

## Contract demonstration

Prepare dependencies once with `cargo fetch --locked`, then run from the workspace root:

```sh
cargo test --offline --locked -p process-supervisor --features test-support --test supervision_contract
cargo test --offline --locked -p process-supervisor --features test-support --test diagnostic_contract
```

Expected result: all selected contract tests pass. They launch only the controlled Rust fixture, exercise real pipes, detect missing and incorrect responses, stop a blocked peer, and enforce output limits. The fixture is built only with the `test-support` feature. Public tests require no private tools or Node cache.

A deterministic private port test covers accepted input followed by pending flush and STOP:

```sh
cargo test --offline --locked -p process-supervisor --lib stop_retains_pending_write_until_flush_resolves
```

This test controls the port response, rather than claiming that every OS will produce native pipe backpressure for the same small input. Actual unkillable processes, startup failure compensation, a persistent Node exchange, other operating systems and resource benchmarks have not been qualified.
