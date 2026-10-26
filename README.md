# Web application security auditing tool

This project is in early development as a free, open-source tool for QA engineers and small development teams. The intended product combines a graphical interface, a command-line interface, and crawling for websites and single-page applications.

## Project status

Rust and Tauri have been selected for the engine, CLI, and desktop application. The pure `audit-core` library contains a scan lifecycle model, bounded header input, response qualification, and an HSTS directive parser. It performs no network, storage, authentication, or process operations. See [the lifecycle module](src/lifecycle.rs) and [its contract tests](tests/lifecycle_contract.rs).

The lifecycle preserves the first stopping reason and accumulates execution issues while finishing. Final write actions carry immutable snapshots. If newer issues arrive during a write, acknowledging that snapshot requests an updated write instead of completing the run. The executor must still correlate acknowledgements with their run and confirm actual storage operations.

The [header module](src/headers.rs) validates already separated fields against explicit count and byte limits. It preserves repeated fields and distinguishes confirmed absence from incomplete capture. Reading raw values requires handling a complete, partial, or unavailable lookup result. The evidence projection contains only known identifiers, observed counts, and capture completeness. Raw input, lookup results, and value iterators cannot be formatted with `Debug`. Each fully consumed lookup scans the bounded field list, and borrowed views can retain their owner's backing buffer. See [the header contract tests](tests/header_contract.rs).

The [response module](src/response.rs) binds a header block to a copied context and rejects contradictory status and section metadata. The [HSTS input module](src/hsts.rs) distinguishes confirmed absence, insufficient evidence, scope exclusions, and a first field ready for parsing. Incomplete capture, unknown representation, or unconfirmed order among repeated fields cannot release a parser input. All recognized qualification reasons remain in value-free evidence. The [response contract tests](tests/response_hsts_contract.rs) use synthetic data.

The [HSTS parser](src/hsts/parser.rs) accepts the qualified first field and caller-owned scratch storage. Explicit budgets bound original input bytes, directive count, and duplicate comparison work. It handles quoted values and rejects repeated names, including unknown extensions. Decimal durations above `u64` have a distinct representation. Results distinguish valid directives, invalid syntax under the documented parser profile, and resource limits. They retain no raw extension text or input references. See [the parser contract tests](tests/hsts_parser_contract.rs).

The [compile-time type contract](tests/header_type_contract.rs) checks the absence of `Debug` and `Display` on raw header, response, HSTS input, and scratch slot types, and of `Iterator` on lookup results, without calling their constructors. This target intentionally contains no runtime tests.

These models do not parse HTTP framing or implement a complete redaction system. A field ready for parsing has not passed syntax validation. Valid syntax under the parser profile does not prove an active browser policy or secure host. Header and parser limits do not protect earlier allocations in a collector or browser library. Response context is supplied by a trusted producer and does not itself verify TLS or correlate events. Evidence still needs the full observation identity and version before it can support an audit finding.

The separate [process supervisor](crates/process-supervisor/README.md) implements one bounded exchange with an explicitly owned child. It can wait for an exact output prefix before sending input and require a bounded diagnostic witness. It checks bytes incrementally, discards diagnostic text, enforces deadlines outside the child, and reports process exit, channel endings, and input flush separately. A managed runtime provides one admission slot, scoped stop controls and retained ownership during unconfirmed cleanup. Its public contract tests use a controlled Rust peer. This is not yet a production Node or browser adapter, a process tree supervisor, or an operating system sandbox.

There is no runnable scanner, GUI, CLI, or CI pipeline yet. The product name and detailed first release scope remain open.

The first release is being designed around mapping SPA routes and application states with security audit results, including authenticated applications in both the GUI and CLI. Planned capabilities include examining HTTP security configuration and reporting evidence and scan coverage. Result comparison and active vulnerability testing remain under consideration.

The first GUI release is intended to support Windows, Linux, and macOS. This is a requirement, not a claim of completed platform testing.

The supervisor also supports a [bounded two-step transcript](crates/process-supervisor/TRANSCRIPT.md) in the same child, with separate prefix admission and flush confirmation for each step.

## Developer checks

Use the toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml), with the native build tools required by your platform. `audit-core` has no external crate dependencies and remains the default workspace member. The separate supervisor uses the dependency versions in [Cargo.lock](Cargo.lock). Run `cargo fetch --locked` once to prepare those dependencies before offline checks. The following checks have been run on Windows:

```sh
cargo test --offline --test lifecycle_contract
cargo test --offline --test header_contract
cargo test --offline --test header_type_contract
cargo test --offline --test response_hsts_contract
cargo test --offline --test hsts_parser_contract
cargo test --offline --doc headers
cargo check --offline --lib
cargo test --offline --locked -p process-supervisor --features test-support --test supervision_contract
cargo test --offline --locked -p process-supervisor --features test-support --test diagnostic_contract
cargo test --offline --locked -p process-supervisor --features test-support --test runtime_contract
cargo test --offline --locked -p process-supervisor --lib runtime::tests::
cargo test --offline --locked -p process-supervisor --lib stop_retains_pending_write_until_flush_resolves
cargo clippy --offline --lib --test hsts_parser_contract --test response_hsts_contract --test header_type_contract -- -D warnings
cargo fmt --all -- --check
```

These checks cover the current libraries. They do not verify a complete scan, platform support, or application performance.

## License

This project is licensed under the GNU General Public License version 3 only (SPDX: GPL-3.0-only). The full license text is included in [LICENSE](LICENSE). Dependency notices for the current lockfile are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Availability

There is no application download or installation command at this stage. Product capabilities described here remain planned apart from the internal libraries identified above.
