# Web application security auditing tool

This project is in early development as a free, open-source tool for QA engineers and small development teams. The intended product combines a graphical interface, a command-line interface, and crawling for websites and single-page applications.

## Project status

Rust and Tauri have been selected for the engine, CLI, and desktop application. The first implementation is an internal Rust library that models the order of scan lifecycle stages. It returns typed actions for future adapters and performs no network, storage, or authentication operations. See [the lifecycle module](src/lifecycle.rs) and [its contract tests](tests/lifecycle_contract.rs).

There is no runnable scanner, GUI, CLI, or CI pipeline yet. The product name and detailed first release scope remain open.

The first release is being designed around mapping SPA routes and application states with security audit results, including authenticated applications in both the GUI and CLI. Planned capabilities include examining HTTP security configuration and reporting evidence and scan coverage. Result comparison and active vulnerability testing remain under consideration.

The first GUI release is intended to support Windows, Linux, and macOS. This is a requirement, not a claim of completed platform testing.

## Developer checks

Use the toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml), with the native build tools required by your platform. The library has no external crate dependencies. The following checks have been run on Windows:

```sh
cargo test --offline --test lifecycle_contract
cargo check --offline --lib
cargo clippy --offline --lib --test lifecycle_contract -- -D warnings
cargo fmt --all -- --check
```

These checks cover the current library. They do not verify a complete scan, platform support, or application performance.

## License

The project adopts GNU GPL version 3 as its licensing baseline. The full text is included in [LICENSE](LICENSE). The exact licensing designation will be recorded before publishing source code or a release.

## Availability

There is no application download or installation command at this stage. Product capabilities described here remain planned apart from the internal library identified above.
