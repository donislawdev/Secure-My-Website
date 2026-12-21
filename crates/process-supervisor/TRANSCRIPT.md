# A bounded two-step exchange

`ProcessExchange` supports two request/reply steps in the same owned child. Use
`InputStart::AfterStdoutSteps { first_stdout_bytes, first_input_bytes }` with the
concatenated expected stdout and input bytes. Both split points must be strictly
inside their corresponding nonempty byte sequences. Existing total limits of
8192 bytes still apply, and no additional unbounded message queue is created.

The first verified stdout prefix admits the first input. After its flush, stdin
stays open. The second input requires both its verified stdout prefix and the
first flush. A later stdout prefix can arrive while that flush is still pending, and
it does not authorize an early second write. Only the final flush closes stdin.
The execution deadline covers both steps and is not renewed between them.

`FirstOpened` and `WaitingSecond` are intermediate states, never success. A
successful two-step exchange requires `SecondOpened` and every existing flush,
witness, EOF and exit condition. STOP prevents additional writes while retaining
ownership until any pending flush settles. Do not retry uncertain writes.

Output beyond the first prefix is rejected before all first-input bytes have
been accepted. This is an observed ordering rule, not proof of the child's causal
ordering across independent OS channels. Byte equality alone does not establish
a successful exchange.

The original `Immediate` and `AfterExpectedStdout` modes retain their behavior.
The process runtime and its one-slot admission policy are shared by both modes.
This finite transcript is not a persistent application IPC protocol, sandbox,
browser adapter or arbitrary callback interface.

From the workspace root, after preparing the locked dependencies:

```sh
cargo test --offline --locked -p process-supervisor --features test-support --test transcript_contract
```

Expected: six passing tests using only the controlled Rust fixture. These cover
two steps, split output, scratch boundaries, invalid plans, truncated or wrong
output, cancellation between steps and the unchanged total deadline. Other
platforms and application memory or latency have not been qualified.
