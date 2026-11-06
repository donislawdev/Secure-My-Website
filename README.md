# Secure My Website

A free, open-source desktop app and CLI for a focused audit of HTTP response headers. Built with Rust, Tauri, React and TypeScript.

## What works today

Enter an HTTP or HTTPS address and inspect eight checks: HTTPS transport, HSTS, CSP, X-Content-Type-Options, Referrer-Policy, frame protection, Permissions-Policy and CORS signals. The desktop interface has a dark theme, English/Polish translations, a finding distribution and expandable explanations. Desktop and CLI share the Rust engine and can export JSON or readable Markdown reports.

This is a **developer preview**. It inspects headers from one response and optionally sends a manually supplied Bearer token. It does not execute JavaScript, perform browser login or crawl pages. It is not a complete vulnerability scanner. A present policy requires contextual review. Missing document headers are not automatically vulnerabilities on an API. There is no overall security score.

### Turn a finding into a next step

In the desktop app, read **Observed setting** beside each check to see values such as `nosniff`, `no-referrer-when-downgrade` or `frame-ancestors 'self'`. Expand a row for the explanation and next step. A live audit also shows the exact HSTS duration when representable and whether the field includes `includeSubDomains`. Live CLI text includes the same additional settings. Saved reports retain their original level of detail. The audit omits raw header values, including policy nonces, tokens and private source URLs.

Guidance is available offline in English and Polish from the shared resources. CLI output stays English. The recommendations draw on the [OWASP HTTP Headers guidance](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html), [MDN HSTS documentation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security) and [MDN CSP guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP). Adapt configuration to your application and verify the actual browser behavior.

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
cargo run --locked -p secure-my-website-cli -- --report report.json
cargo run --locked -p secure-my-website-cli -- --report report.json --status warning
cargo run --locked -p secure-my-website-cli -- --help
```

Exit codes: `0` means a report without warning findings, `1` means a report with warning findings, and `2` means invalid input or a request/file/output failure. Review/information findings alone do not change exit code `0`. A zero exit code is **not** a certificate of security. Reports go to stdout unless a file is selected. Errors and file-save confirmations go to stderr. CLI messages and Markdown reports use the central English resources regardless of the GUI language.

### Filter findings by status

In the desktop results, use **Show findings** to select a status. Choose **All statuses** to return to the full list. A new report starts with all findings visible. The chart and file exports always cover all eight checks.

For CLI text output, add `--status warning` to a URL or to `--report PATH`. Other choices are `pass`, `review`, `info` and `not-applicable`. The filtered view shows the number of matches and the warning count for the full report. Even with zero matches, exit code 1 means the report contains warnings. JSON, Markdown and dry runs do not accept a status filter.

## Open a saved report

Select **Open JSON report** in the desktop app, or run `secure-my-website --report report.json`. This displays a saved schema 3 report without sending HTTP requests, reading a token, reassessing findings or filling in the audit form. Cancelling the file dialog or opening an invalid file keeps the previous result. Opening a file clears any token waiting in the desktop form.

Saved reports are marked as read only. Their source and authenticity are unverified. When viewing a single file, the CLI exit code reflects its recorded warnings. Use `--status` to filter a single report or `--compare` to review a second report.

### Compare two saved reports

Open the first file in the desktop app, then select **Compare with another report**. Expand a changed check to see the status, explanation and next step from each file. **Back to first report** returns to your original view. In the CLI, run:

```sh
secure-my-website --report first.json --compare second.json
```

The comparison works offline. It matches checks by ID and shows changes in the order of the first file. A change in the explanation or next step appears even when the status stays the same. Each file's response origin, HTTP status, authentication mode and redirects are shown separately. Timings, header counts and unrecognized fields are excluded from the comparison.

Before interpreting a difference, check which page, account and rule version each audit used. The files omit those details. For example, a 403 response after a deployment can have different headers from the page that previously returned 200. In comparison mode, exit code `0` means both files were compared successfully, including when differences or warnings are present. Exit code `2` means the comparison failed. Comparison writes text to stdout and errors to stderr.

The reader accepts ordinary UTF-8 JSON files up to 64 KiB, with an optional UTF-8 BOM. It checks the supported schema, eight unique known findings, resource keys, integer ranges and a canonical HTTP(S) origin without credentials, paths, queries or fragments. Missing fields, duplicate known fields, unsupported versions and invalid values are rejected. Unknown fields are ignored for display. Loaded reports cannot be exported by the app, so unsupported fields are not silently discarded during a rewrite. Keep the original file. No report history is stored automatically, and versions 1 or 2 are not migrated.

Use files in a directory you control. Reads are bounded even if a file grows, but filesystem operations have no deadline and are not isolated from another process changing the file during opening. A network-mounted file may involve filesystem traffic even though the app makes no HTTP request.

## Save a report

After a desktop audit, select **Save JSON** or **Save Markdown** and choose a new filename in the system dialog. Export uses the last completed result without another network request. Markdown uses the current interface language. Cancelling the dialog keeps your results. Starting another audit clears the previous result, including when the new audit fails.

In the CLI, combine `--output PATH` with `--json` or `--markdown`. The parent directory must exist. Omit `--output` or use `--output -` to write to stdout. `--dry-run` requires `--output` and prints a text plan without sending requests or creating files. It exits with `0` for a valid plan and does not test network access, permissions or disk space.

Existing files, directories and links are never replaced. A report is prepared in memory within a 64 KiB output limit, written to a temporary file in the destination directory and published only after the full content is written and synchronized. A failed write does not publish a partial report under the chosen filename. An abrupt shutdown can leave a temporary file. This does not guarantee filesystem durability after a power loss or protection against another process changing a shared destination directory. Use a directory you control.

New JSON reports use schema version `3`, adding a `guidanceKey` resource key to every finding. All version 2 fields remain, including `authentication: "none" | "bearer"`, which describes how the request was sent, not whether the token was accepted. Consumers of versions 1 or 2 need to support version 3 explicitly. Within a supported version, ignore unrecognized fields. The app does not import or migrate older reports. JSON contains message keys, while Markdown includes readable guidance without requiring the application's resources. Markdown is not a machine import format. Reports retain warnings, review findings, stopped redirects and response status. They include the response origin, which can identify a private host, but omit paths, queries, fragments, raw headers, tokens and cookie values. Different paths can produce reports with the same origin. Review exports before sharing them.

## Audit with a Bearer token

In the desktop form, select **Bearer token** and paste the raw token into **Access token**, without the `Bearer ` prefix. Enter the exact HTTPS endpoint that should receive it. Starting the audit clears the field. The token is not kept in React state or saved as a setting, and must be supplied again for another audit. Changing back to **No token** also clears the field.

The CLI accepts `--bearer-stdin`. Redirect a trusted secret source into stdin. It reads one line (LF or CRLF), or up to EOF, and rejects interactive terminal input. For example, in a POSIX shell with an existing access-controlled token file:

```sh
secure-my-website https://your-website.com/api/account --bearer-stdin --json < /path/to/token
```

Do not put the token itself in command arguments or shell history. There is no token argument or environment-variable option. Input is bounded to an 8192-byte raw token. The producer must finish the line or close its output. The network deadline starts after token input. `--dry-run` does not read stdin or validate the token.

Bearer requests use exactly one GET over verified HTTPS and **never follow redirects**, even to the same origin. There is no HTTP fallback. A redirect is reported so you can review the destination before explicitly auditing it. A JWT is treated as an opaque token, without decoding, signature validation, acquisition or refresh. Input follows the [RFC 6750 token grammar](https://www.rfc-editor.org/rfc/rfc6750#section-2.1).

HTTP 401 and 403 remain response reports with explicit explanations. They do not automatically cause exit code `2`. A 2xx response does not prove that the server accepted the token, and this feature does not test role or tenant authorization.

The Rust token type cannot be serialized, redacts debug output and marks its HTTP header sensitive. Owned input/build buffers are cleared on drop. This does not guarantee erasure of every copy in the webview, IPC, HTTP/TLS libraries, allocator, crash dump or swap. No token is deliberately persisted by the application or included in reports.

For a local target without contacting a third-party website:

```sh
cargo run --locked -p header-audit --example local_fixture
```

Copy the printed loopback address into the desktop app or CLI. It intentionally uses HTTP, so a transport warning is expected. To try a redirect loop, append `/redirect-loop` to the address. The audit stops with a message about a previously requested address. Stop the fixture with Ctrl+C.

Append `/no-content` to see the four HTML checks marked as not applicable on a 204 response, or `/not-modified` to see which policies need a full response after a 304.

## Request and data boundaries

- The header audit sends GET requests and drops response bodies. The optional HTTP/3 check sends a separate anonymous HEAD request.
- No credentials unless an explicit Bearer token is provided. No cookies, environment/system proxy, automatic retries, JavaScript, third-party assets or telemetry.
- TLS certificate verification stays enabled. There is no option to disable it.
- An anonymous audit follows at most five redirects in total, within the same origin or from default HTTP to default HTTPS on the same host. Other hosts/ports and HTTPS downgrades are not followed. Bearer requests follow no redirects.
- If the audit starts with HTTP and reaches HTTPS, the transport check warns about the first unencrypted request. The other checks use the last response received. Starting directly at the HTTPS address lets you check that entry point separately.
- A redirect back to a URL already requested in the same audit stops the chain before another GET. The comparison includes the path and query and ignores the fragment. The desktop and CLI distinguish a repeated address from a chain that exceeds the redirect limit.
- A 15-second request-chain budget, five-second connection timeout, 128 header fields, 64 KiB total header names/values and 16 KiB per value. Application header limits do not claim to bound earlier allocations inside the HTTP library or total process RAM.
- Reports include the origin, HTTP status, response protocol, HTTP/3 test outcome, counters and findings. They omit paths, queries, fragments, raw headers and cookie values. No scan history is saved.

### Read the protocol results

When the regular HTTPS connection fails, an enabled HTTP/3 check can still test the host and port you entered. Its result appears beside the header audit error. In the CLI this goes to stderr with exit code 2. Header findings and export files require a response to the regular audit.

**Response protocol** is the HTTP version of the final response received by the header audit. On HTTPS the client offers HTTP/2 and HTTP/1.1. A site that supports several versions can use different protocols for different clients.

**HTTP/3 availability** starts as **Not tested**. Select **Also check HTTP/3 availability** in the desktop app or add `--probe-http3` to a live CLI audit. For example:

```sh
secure-my-website https://your-website.com --probe-http3
```

The check sends HEAD to `/` over QUIC on the final HTTPS host and port. It uses certificate verification and sends no token, cookies, original path or query. It allows eight additional seconds, follows no redirects and does not probe alternate services or ports. Any final HTTP/3 response, including 403, confirms that the protocol worked from this machine. A timeout or connection failure leaves availability unconfirmed. The header audit can therefore show **HTTP/2** and **HTTP/3 confirmed** together. Saved schema 3 reports can include `httpVersion` and `http3Probe`. An older report without these fields shows **Not recorded**.

Localhost and LAN targets are supported when explicitly entered. Bearer still requires a trusted HTTPS certificate for these targets. Inspect only targets you are authorized to assess. CSP script declarations and frame protection are inspected as described below. Permissions-Policy presence requires review. CORS is not validated through Origin probes or browser credential behavior. HSTS uses the existing bounded core parser, and repeated fields with unconfirmed ordering remain unassessed. No browser policy or preload lookup is performed.

### HTML check applicability

CSP, Referrer-Policy, frame protection and Permissions-Policy checks apply to declared `text/html` and `application/xhtml+xml` responses. A single other supported media type, such as `application/json`, keeps these HTML checks not applicable. Missing, empty, repeated (even identical), combined or unsupported Content-Type declarations produce review findings instead. Wildcards and the unspecified `unknown/unknown` and `application/unknown` types also require review. HTTPS, HSTS, nosniff and CORS remain independent of this qualification. Stopped redirects still leave response-header checks unassessed.

HTTP 204 and 205 have no document to assess, even if the server declares HTML. The four HTML checks are marked as not applicable. For HTTP 304, the audit lacks the stored response needed to interpret policy updates. All six policy checks, including nosniff and CORS, require review. Transport and HSTS use the observed connection and response. A zero Content-Length alone does not skip any checks.

The qualifier accepts ASCII media types with token or quoted parameters, using the [HTTP media-type syntax](https://httpwg.org/specs/rfc9110.html#media.type) within the existing header limits. It checks the entire value so a second declaration after a parameter is not hidden. It does not reproduce browser error recovery or MIME sniffing. A declaration does not establish the actual body format or browser behavior, and review does not mean the browser rejects the response. No body reads, requests or raw header values are added.

### CSP script declarations

For HTML responses, the CSP finding distinguishes empty fields, missing script source directives, partial script controls, and declarations containing `unsafe-inline` or `unsafe-eval`. It respects the first occurrence of each directive and the context-specific `script-src`/`default-src` fallbacks. Element and attribute directives do not supply the `unsafe-eval` check. Multiple nonempty enforcing policies receive a separate review result because permissions cannot simply be combined. These distinctions follow the [CSP3 processing model](https://www.w3.org/TR/CSP3/#directive-script-src).

Every present enforcing CSP remains a review finding. Keyword presence does not prove script execution or XSS, and keyword absence does not establish a strong policy. The inspector does not validate source expressions, nonce quality, hashes, strict-dynamic behavior, sandbox, Trusted Types, document policies or actual browser enforcement. Report-Only remains separate from enforcement.

Script and frame checks share one bounded scan with the limits below. No raw policy values, nonce values or reporting URLs are retained in findings. No additional requests or dependencies are introduced. JSON remains schema 3 with additional resource keys. The current reader preserves older keys, including `detail.cspPresent`, while older readers may reject new keys. Saved reports are not reassessed.

### Frame protection

For HTML responses, the audit inspects enforcing `frame-ancestors` before considering `X-Frame-Options`. `default-src`, `frame-src` and report-only policies do not replace it. Repeated CSP fields and comma-separated policies restrict together, while the first `frame-ancestors` within each policy takes precedence over later duplicates. These distinctions follow the [CSP processing model](https://www.w3.org/TR/CSP3/#directive-frame-ancestors).

An empty source list, a single `'none'`, or a single `'self'` is recognized as a restriction. Other source lists need contextual review, even alongside `X-Frame-Options: DENY`. If no enforcing `frame-ancestors` is found, the existing single-value X-Frame-Options check applies. This is a bounded header assessment, not a browser embedding test or proof that clickjacking is impossible.

Inspection uses no copied policy strings and is limited to 32 policy segments and 128 directive segments across enforcing CSP headers, counting empty segments too. Unsupported bytes, double-quoted input, invalid directive names or a reached limit produce an unassessed review result rather than a positive fallback. Policy values, nonce values and reporting URLs are never included in the result. The report still contains eight checks.

### Referrer policy

For a single HTML response header, the audit selects the last recognized Referrer-Policy value in a comma-separated fallback list. Unknown canonical tokens and empty segments do not replace a recognized value. This follows the selection rule in the [Referrer Policy draft](https://w3c.github.io/webappsec-referrer-policy/#parse-referrer-policy-from-header). Each of the eight recognized policies has its own explanation. Policies that permit the page path and query to reach other origins (`unsafe-url` and `no-referrer-when-downgrade`) produce a warning about potential disclosure, not a claim of an observed leak. Such warnings can produce the existing CLI exit code `1`.

Missing headers remain informational. Repeated fields require review because the collector does not confirm their wire order. A present field without a recognized value, noncanonical casing, unsupported syntax or more than 32 segments (including empty segments) also requires review. This bounded inspector supports lowercase, unquoted policy tokens and does not inspect document overrides, browser preferences or outgoing Referer headers. It retains no raw policy values and adds no requests or dependencies.

### CORS declarations

The audit distinguishes wildcard, literal `null` and a single canonical HTTP(S) origin, with or without `Access-Control-Allow-Credentials: true`. Repeated fields, unsupported origins and invalid credentials values receive specific review explanations and next steps. Missing origin and credentials fields remain informational. These checks use the existing response and send no Origin probes or preflights. They do not establish trusted callers, origin reflection, cache behavior, authorization or successful browser access.

Interpretation follows the [Fetch CORS rules](https://fetch.spec.whatwg.org/#cors-check). In particular, wildcard plus credentials is not evidence of data exposure. The literal `null` can represent distinct [opaque origins](https://html.spec.whatwg.org/multipage/browsers.html#concept-origin-opaque), so it does not identify one trusted site. Present configurations stay review findings, not a security pass.

Origin parsing supports canonical HTTP(S) origins up to 4096 bytes, with no wildcard host patterns. Other representations remain unassessed. No raw CORS values are included in reports. The JSON shape stays at schema 3 and the current reader retains earlier resource keys. Older readers may reject reports containing the new keys. Opening a saved report preserves its assessment instead of running the new rules.

## Code layout

| Component | Responsibility |
| --- | --- |
| `src/` (`audit-core`) | Dependency-free `no_std` lifecycle, bounded header/response models and HSTS parser |
| `crates/header-audit/` | Shared HTTP collection, rules, report schema, bounded JSON viewing, JSON/Markdown exports and text resources |
| `apps/cli/` | CLI arguments, text/JSON output and exit codes |
| `apps/desktop/` | Tauri backend and typed React interface; no target-site rendering |
| `resources/` | Shared English keys and Polish GUI translations |
| `crates/process-supervisor/` | Existing process supervision library for future browser integration |

SPA mapping, browser login sessions, token acquisition/refresh, a browser adapter and broader security rules remain later work. They do not block this response-header milestone.

## Development checks

```sh
npm run build:ui
npm run test:ui
cargo fmt --all --check
cargo test --locked --workspace --exclude secure-my-website-desktop
cargo clippy --locked --workspace --all-targets -- -D warnings
npm run desktop:build
```

The integration tests use local HTTP and HTTPS fixtures. Ephemeral test certificates are trusted only by the test client, without changing system trust. Tests check real Bearer requests, refusal of redirects and untrusted TLS, bounded token input, token-free reports, HTTP 401/403 context, anonymous redirect budgets, completion without body reads, rule semantics, CLI exit codes, translation keys and basic UI design conventions. Public checks do not require private development tools or caches. CI runs the build/test workflow on Windows, Linux and macOS.

## License

[GPL-3.0-only](LICENSE). Dependency notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). No installer or official binary release is published yet; complete target-specific distribution notices must accompany any future release.
