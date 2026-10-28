# Secure My Website

A free, open-source desktop app and CLI for a focused audit of HTTP response headers. Built with Rust, Tauri, React and TypeScript.

## What works today

Enter an HTTP or HTTPS address and inspect eight checks: HTTPS transport, HSTS, CSP, X-Content-Type-Options, Referrer-Policy, frame protection, Permissions-Policy and CORS signals. The desktop interface has a dark theme, English/Polish translations, a finding distribution and expandable explanations. Desktop and CLI share the Rust engine and can export JSON or readable Markdown reports.

This is a **developer preview**. It observes one response, does not execute JavaScript or authenticate, and does not crawl pages. It is not a complete vulnerability scanner. A present policy requires contextual review; missing document headers are not automatically vulnerabilities on an API. There is no overall security score.

## Run the desktop app

Install the [Tauri system prerequisites](https://v2.tauri.app/start/prerequisites/), Rust through rustup, and Node.js 26.12.1 or a compatible current Node release. Rust is pinned in `rust-toolchain.toml`; dependency versions are locked.

```sh
npm ci --ignore-scripts
npm run desktop
```

To build a local standalone development executable without an installer:

```sh
npm run desktop:build
```

On Windows the executable is `target/debug/secure-my-website-desktop.exe`. It requires the WebView2 runtime. Linux requires the Tauri WebKitGTK and OpenSSL development/runtime dependencies; macOS uses the system webview and native TLS backend. Windows builds and engine/CLI tests have run locally. Linux/macOS CI is configured; this README does not claim their results in advance. Automated visual inspection was unavailable during the initial implementation, so the first layout still needs a human review.

### Known Linux dependency limitation

Checked on 2026-10-29: the Linux desktop dependency graph includes `glib 0.18.5` through Tauri's GTK3 stack. [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429.html) describes undefined behavior in `VariantStrIter`. The fix is in `glib >=0.20.0`, but the current GTK3 graph requires the `0.18` line, whose latest published version is `0.18.5`. Adding a newer direct dependency would leave the affected version in the graph.

The alert remains open. This preview has not established that the affected API is unreachable. A Linux release requires a verified fix or separately reviewed mitigation. The CLI and Windows desktop runtime dependency graphs do not include this crate.

## Run the CLI

```sh
cargo run --locked -p secure-my-website-cli -- https://your-website.com
cargo run --locked -p secure-my-website-cli -- https://your-website.com --json
cargo run --locked -p secure-my-website-cli -- https://your-website.com --markdown --output report.md
cargo run --locked -p secure-my-website-cli -- https://your-website.com --json --output report.json --dry-run
cargo run --locked -p secure-my-website-cli -- --help
```

Exit codes: `0` means a report without warning findings, `1` means a report with warning findings, and `2` means invalid input or a request/output failure. Review/information findings alone do not change exit code `0`. A zero exit code is **not** a certificate of security. Reports go to stdout unless a file is selected. Errors and file-save confirmations go to stderr. CLI messages and Markdown reports use the central English resources regardless of the GUI language.

## Save a report

After a desktop audit, select **Save JSON** or **Save Markdown** and choose a new filename in the system dialog. Export uses the last completed result without another network request. Markdown uses the current interface language. Cancelling the dialog keeps your results. Starting another audit clears the previous result, including when the new audit fails.

In the CLI, combine `--output PATH` with `--json` or `--markdown`. The parent directory must exist. Omit `--output` or use `--output -` to write to stdout. `--dry-run` requires `--output` and prints a text plan without sending requests or creating files. It exits with `0` for a valid plan and does not test network access, permissions or disk space.

Existing files, directories and links are never replaced. A report is prepared in memory within a 64 KiB output limit, written to a temporary file in the destination directory and published only after the full content is written and synchronized. A failed write does not publish a partial report under the chosen filename. An abrupt shutdown can leave a temporary file. This does not guarantee filesystem durability after a power loss or protection against another process changing a shared destination directory. Use a directory you control.

JSON keeps schema version `1`, including the original findings and message keys. Markdown is a readable view, not a machine import format. Reports retain warnings, review findings, stopped redirects and response status. They include the response origin, which can identify a private host, but omit paths, queries, fragments, raw headers and cookie values. Different paths can produce reports with the same origin. Review exports before sharing them.

For a local target without contacting a third-party website:

```sh
cargo run --locked -p header-audit --example local_fixture
```

Copy the printed loopback address into the desktop app or CLI. Stop the fixture with Ctrl+C. It intentionally uses HTTP, so a transport warning is expected.

## Request and data boundaries

- GET requests only; response bodies are dropped without being consumed or rendered.
- No credentials, cookies, environment/system proxy, automatic retries, JavaScript, third-party assets or telemetry.
- TLS certificate verification stays enabled. There is no option to disable it.
- Up to five redirects within the same origin, plus the same-host default HTTP-to-HTTPS upgrade. Other hosts/ports and HTTPS downgrades are not followed.
- A 15-second request-chain budget, five-second connection timeout, 128 header fields, 64 KiB total header names/values and 16 KiB per value. Application header limits do not claim to bound earlier allocations inside the HTTP library or total process RAM.
- Reports contain the origin, HTTP status, counters and finding identifiers/message keys. They omit paths, queries, fragments, raw headers and cookie values. No scan history is saved.

Localhost and LAN targets are supported when explicitly entered. Inspect only targets you are authorized to assess. CSP and Permissions-Policy presence is reported for review; CORS is not validated through credentialed or Origin probes. HSTS uses the existing bounded core parser, and repeated fields with unconfirmed ordering remain unassessed. No browser policy or preload lookup is performed.

## Code layout

| Component | Responsibility |
| --- | --- |
| `src/` (`audit-core`) | Dependency-free `no_std` lifecycle, bounded header/response models and HSTS parser |
| `crates/header-audit/` | Shared HTTP collection, rules, report schema, JSON/Markdown exports and text resources |
| `apps/cli/` | CLI arguments, text/JSON output and exit codes |
| `apps/desktop/` | Tauri backend and typed React interface; no target-site rendering |
| `resources/` | Shared English keys and Polish GUI translations |
| `crates/process-supervisor/` | Existing process supervision library for future browser integration |

SPA mapping, login sessions, Bearer authentication, a browser adapter and broader security rules remain later work. They do not block this response-header milestone.

## Development checks

```sh
npm run build:ui
cargo fmt --all --check
cargo test --locked --workspace --exclude secure-my-website-desktop
cargo clippy --locked --workspace --all-targets -- -D warnings
npm run desktop:build
```

The integration tests use local HTTP fixtures. They check real requests, redirect refusal/budgets, completion without body reads, rule semantics, secret-free JSON, CLI exit codes, translation keys and basic UI design conventions. Public checks do not require private development tools or caches. CI runs the build/test workflow on Windows, Linux and macOS.

## License

[GPL-3.0-only](LICENSE). Dependency notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). No installer or official binary release is published yet; complete target-specific distribution notices must accompany any future release.
