# Secure My Website

A free, open-source desktop app and CLI for a focused audit of HTTP response headers. Built with Rust, Tauri, React and TypeScript.

## What works today

Enter an HTTP or HTTPS address, or a list of up to 20, and inspect thirteen checks for each: HTTPS transport, HSTS, CSP, X-Content-Type-Options, Referrer-Policy, frame protection, Permissions-Policy, CORS signals, cross-origin isolation, outdated security headers, cookies, software disclosure and response caching. The desktop app has a dark interface in English and Polish. It opens in the language you chose last time, or in the language of your system. Each result opens with one sentence and the problems to fix first, then lists the checks in groups, problems first. Desktop and CLI share the Rust engine and save reports as HTML, Markdown or JSON.

This is a **developer preview**. It inspects headers from one response for each address and optionally sends a manually supplied Bearer token. It does not execute JavaScript, perform browser login or crawl pages. It is not a complete vulnerability scanner. A present policy requires contextual review. Missing document headers are not automatically vulnerabilities on an API. There is no overall security score.

### Turn a finding into a next step

The result of each address opens with one sentence that says whether the site is in order and, when it is not, up to three problems to fix first. Select one to go to its check. The checks follow in groups: **To fix**, **Worth a look** and **In order**. Results that need nothing, information and not applicable, wait folded under **Nothing to do**.

Each check shows a short summary of what was seen under its name. Select the check to open **What it means**, **What to do** for a problem or a setting worth a look, and **Technical details** with what the check saw. **Open all** opens every check at once. JSON saves the recognized settings. HTML reports fold the technical details under each check, and Markdown reports and CLI text list them at the end.

Guidance is available offline in English and Polish from the shared resources. CLI output stays English. The recommendations draw on the [OWASP HTTP Headers guidance](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html), [MDN HSTS documentation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security) and [MDN CSP guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP). Adapt configuration to your application and verify the actual browser behavior.

## Run the desktop app

Install the [Tauri system prerequisites](https://v2.tauri.app/start/prerequisites/), Rust through rustup, and Node.js 26.13.1 or a later Node.js 26 release. Rust is pinned in `rust-toolchain.toml`, and dependency versions are locked.

```sh
npm ci --ignore-scripts
npm run desktop
```

To build a local standalone development executable without an installer:

```sh
npm run desktop:build
```

On Windows the executable is `target/debug/secure-my-website-desktop.exe`. It requires the WebView2 runtime. GitHub and Donate in the top bar open the project's repository and its support page in your default browser, and the window opens no other page. When no browser starts, the window shows the address to open by hand. The Linux desktop uses Tauri's WebKitGTK dependencies. The macOS desktop uses the system webview. The audit uses Rustls with platform certificate verification.

## Run the CLI

```sh
cargo run --locked -p secure-my-website-cli -- https://your-website.com
cargo run --locked -p secure-my-website-cli -- https://your-website.com --json
cargo run --locked -p secure-my-website-cli -- https://your-website.com --markdown --output report.md
cargo run --locked -p secure-my-website-cli -- https://your-website.com --html --output report.html
cargo run --locked -p secure-my-website-cli -- https://your-website.com --json --output report.json --dry-run
cargo run --locked -p secure-my-website-cli -- https://your-website.com/ https://your-website.com/login --json --output scan.json
cargo run --locked -p secure-my-website-cli -- --url-list pages.txt --html --output scan.html
cargo run --locked -p secure-my-website-cli -- --report report.json
cargo run --locked -p secure-my-website-cli -- --report report.json --status warning
cargo run --locked -p secure-my-website-cli -- --help
cargo run --locked -p secure-my-website-cli -- --version
```

`--version` prints the version of the program and of the two file formats it writes: the report format of the JSON files and the project file format. Keep it in CI logs, so a result can later be traced to the program and the format that produced it.

Exit codes: `0` means a report without warning findings, `1` means a report with warning findings, `2` means invalid input or a request/file/output failure, and `3` means an incomplete scan, in which at least one of several addresses has no result, as described in [Check several addresses at once](#check-several-addresses-at-once). Findings that are worth a look (`review`) or information alone do not change exit code `0`. A warning that a project accepts does not count, as described in [Accept a warning in a project](#accept-a-warning-in-a-project). With `--baseline`, exit code `1` means a new warning instead, as described in [Compare an audit with a baseline](#compare-an-audit-with-a-baseline). A zero exit code is **not** a certificate of security. Reports go to stdout unless a file is selected. Errors and file-save confirmations go to stderr. CLI messages and the Markdown and HTML reports it writes use the central English resources regardless of the GUI language.

In a terminal, the text view starts with the same sentence and the problems to fix first, lists the checks in groups and ends with the technical details: the response facts in a column and what each check saw. Each result has a glyph and a word: ▲ To fix, ◆ Worth a look, ✓ In order, i Information and - Not applicable. Information and not applicable results are listed together under Nothing to do. Colour is added only when the output is a terminal that shows it and `NO_COLOR` is not set. On Windows that means a console where colour codes are already turned on, such as PowerShell 7 or Windows Terminal. The program reads the console mode and never changes it. Piped and redirected output never contains colour codes.

### Filter findings by status

The desktop app and the reports always show all thirteen checks, in groups. For CLI text output, add `--status warning` to a URL or to `--report PATH`. Other choices are `pass`, `review`, `info` and `not-applicable`. The filtered view keeps the opening sentence and the counters, shows the checks of that status with their technical details, and gives the number of matches and the warning count for the full report. Even with zero matches, exit code 1 means the report contains warnings. JSON, Markdown and dry runs do not accept a status filter.

## Check several addresses at once

One scan checks up to 20 addresses, one after another in the order you give them, with the same settings, and writes one report. In the desktop app, select **Add address** under the address field, or paste a list with one address per line into a field. Each address then has its own field with a remove button. While a scan runs, the window shows which address it is checking, and **Stop after this address** records the remaining addresses as not checked. The result lists every address with its checks counted in the same groups as its own result: To fix, Worth a look, In order and Nothing to do. Select an address to see its checks below the list.

In the CLI, give several addresses, or put them in a UTF-8 text file with one address per line and pass it with `--url-list`. The file can be up to 8 MiB. Blank lines and lines that start with `#` are skipped. The CLI prints one progress line for each address to stderr.

```sh
secure-my-website https://example.com/ https://example.com/login --json --output scan.json
secure-my-website --url-list pages.txt --baseline baseline.json
```

The whole list is checked before the first request. An invalid address, an address that is on the list twice or more than 20 addresses stop the scan with exit code `2`, and the message names the address, or the line of the file. Two addresses that differ only after `?` or `#` count as the same address, because the report does not keep that part. With a token, every address must use HTTPS with the same scheme, host and port, so one token never goes to a second site.

Each address has its own 15-second limit and redirect budget. When an address fails, the scan continues and the report says why that address has no result. The CLI then exits with code `3`, even when other addresses have warnings, so a CI job never passes on part of the list. A scan of a single address that fails exits with code `2` and writes no report, as before. The optional HTTP/3 check runs once for each origin of the scan.

### Find pages in a sitemap or a file

A site often has more pages than one scan checks. The desktop app and the CLI can find them in the sitemaps of the site, or read them from a file, and suggest a sample to check.

In the desktop app, select **Find pages** under the address fields. Enter the site or the address of a sitemap and select **Search the site**, or select **Open a file**. The app lists the pages found by section, with the suggested sample already selected, and says what it left out. Filter the list by part of an address, select up to 20 pages, then select **Use selected pages**. They replace the addresses in the form, and nothing is checked until you select **Inspect**. **Stop** ends a search. The list shows up to 100 pages of each section and 400 pages in all, and the filter finds the others. The app searches and reads files the same way as the CLI described below.

```sh
secure-my-website --sitemap https://example.com/ --json --output scan.json
secure-my-website --pages-from pages.csv --save-url-list pages.txt
secure-my-website --url-list pages.txt
```

`--sitemap` takes the address of the site or of a sitemap. For a site, the CLI reads the `Sitemap:` lines of its `robots.txt`, or `/sitemap.xml` when there are none, and follows sitemap index files. It requests only the same site, or its HTTPS version on the same host, never sends a token, and stops after 50 sitemaps or 60 seconds. Sitemaps on another host are not downloaded. `--pages-from` reads a file instead and sends nothing until the scan: a sitemap (`.xml` or `.xml.gz`), a CSV file or a text list with one address per line. In a CSV file the addresses come from a column named `url` or `address`, or else from the first column of full `http://` or `https://` addresses. A CSV file or text list should be UTF-8. Spreadsheets sometimes save CSV in the code page of the system, and then the CLI reads the entries that are UTF-8 and says how many it skipped. A UTF-16 file, such as Excel "Unicode text", is refused with a hint to save it as CSV UTF-8. A file can be up to 50 MiB.

Up to 10,000 pages are kept, each once. Addresses that differ only after `?` or `#` count as one page, as in a scan. The suggested sample is the home page, then one page from each section of the site, named by the first part of the path, and from each level under it, up to 20 pages. It is a starting point, not a list of every page template. The CLI prints how many pages it found and what it left out, such as repeated addresses, addresses on another site or sitemaps it could not read, then checks the sample like an address list.

To choose other pages, `--save-url-list FILE` saves every page found as an address list instead of scanning. The suggested pages are active and the others are commented out with `#`, grouped by section. Add or remove `#` in front of an address, then check the list with `--url-list`. Finding a page is not checking it: only the pages in the scan get a report.

## Save a scan as a project

A project file keeps the addresses of a scan and its options, so the same scan can be opened again in the desktop app or run by the CLI, for example in CI. It never holds the access token or any result.

In the desktop app, **Save project** in the top bar saves the filled addresses, the access mode and the HTTP/3 option. The addresses are checked first, as when you inspect, and an invalid one is marked in the form. The save dialog asks before it replaces a file. **Open project** fills the form from a project file and sends nothing. When the project uses a token, the token field stays empty until you enter the token.

In the CLI, `--save-project FILE` saves the addresses from the arguments or from `--url-list`, with `--probe-http3` and `--bearer-stdin`, and sends no request. It reads no token and never replaces an existing file. `--project FILE` runs the saved scan. Add `--bearer-stdin` exactly when the project uses a token. `--dry-run` checks a project and shows its plan without a request.

```sh
secure-my-website https://example.com/ https://example.com/login --save-project shop.json
secure-my-website --project shop.json --dry-run
secure-my-website --project shop.json --json --output scan.json --baseline baseline.json
```

A project is a small JSON file. The app writes every setting, in this order, with two-space indentation, so saving the same project again gives the same file. A hand-written project can leave out `authentication` (default `"none"`), `probeHttp3` (default `false`) and `acceptedWarnings` (default none).

```json
{
  "schemaVersion": 1,
  "addresses": [
    "https://example.com/",
    "https://example.com/search?q=shoes"
  ],
  "authentication": "none",
  "probeHttp3": false,
  "acceptedWarnings": []
}
```

Each address is saved as it will be requested, with `https://` added when the scheme was left out and without the part after `#`. The part after `?` is kept, because it is part of the request, so do not save addresses that carry secrets. A project file can be up to 1 MiB. A setting the app does not know, a setting given twice or a wrong value stops the CLI with exit code `2` before any request, and the message names the setting, the JSON line, the address or the accepted warning. Until the first release, the project format can change in incompatible ways.

### Accept a warning in a project

Some warnings are deliberate, for example a staging site without HSTS. A project can accept such a warning with a reason and, optionally, a last day. An accepted warning stays a warning in every report and every saved file. A CLI run of the project does not return `1` because of it, and the answer at the top of a result in the desktop app and in CLI text leaves it out of the problems to fix first and says how many warnings of the page are accepted. After its last day, counted in UTC, the warning counts again.

In the desktop app, open a warning in the results of a scan and choose **Accept warning**. Enter the reason, choose whether it applies to this address or to every address of the project, and optionally pick the last day. The form lists the accepted warnings, where you can remove them, and **Save project** writes them to the file. A report opened from a file is not judged by the accepted warnings in the form.

In a project file, each accepted warning names one warning: `check` and `detail` are the `id` and the `detailKey` of the warning in a JSON report. When the same check later warns for another reason, that is another warning, and it is not accepted.

```json
"acceptedWarnings": [
  {
    "check": "hsts",
    "detail": "detail.hstsMissing",
    "address": "https://staging.example.com/",
    "reason": "Staging has no HSTS by design. Production sends it.",
    "lastDay": "2027-03-31"
  }
]
```

`address` is optional. It must be one of the project's addresses without the part after `?`, and without it the accepted warning covers every address of the project. `lastDay` is optional and written `YYYY-MM-DD`. Without it the warning stays accepted until you remove it. The reason is one line of up to 500 characters. A project can accept up to 100 warnings, and two accepted warnings for the same warning on the same address are an error.

The CLI marks each accepted warning in the text output and ends with a summary: how many warnings are accepted, which acceptances have passed their last day and which matched no warning, for example because the problem was fixed. When the report goes to a file, or to stdout as JSON, Markdown or HTML, the summary goes to stderr. With `--baseline`, a new warning that the project accepts keeps exit code `0`.

## Open a saved report

Select **Open report** in the desktop app and choose a JSON report, or run `secure-my-website --report report.json`. This displays a saved schema 3 report without sending HTTP requests, reading a token, reassessing findings or filling in the audit form. Cancelling the file dialog or opening an invalid file keeps the previous result. Opening a file clears any token waiting in the desktop form.

Saved reports are marked as read only. Their source and authenticity are unverified. When viewing a single file, the CLI exit code reflects its recorded warnings. Use `--status` to filter a single report or `--compare` to review a second report.

### Compare two saved reports

Open the first file in the desktop app, then select **Compare with another report**. Expand a changed check to see the status and explanation from each file, and what to do for a side with a problem or a setting worth a look. **Back to first report** returns to your original view. In the CLI, run:

```sh
secure-my-website --report first.json --compare second.json
```

The comparison works offline. Two reports of one address each are compared directly, even when their addresses differ, so you can compare staging with production. Reports of several addresses are matched address by address. An address that only one report lists is shown as missing from the other, and every warning of an address the first report has no result for counts as new. Within an address, checks are matched by ID and changes are shown in the order of the first file. A change in the explanation or next step appears even when the status stays the same. Each file's response origin, HTTP status, authentication mode and redirects are shown separately. Timings, header counts and unrecognized fields are excluded from the comparison. A check that warns in the second file without the same warning in the first is marked **New warning**.

Before interpreting a difference, check which account and rule version each audit used. The files omit those details. For example, a 403 response after a deployment can have different headers from the page that previously returned 200. With `--compare`, exit code `0` means both files were compared successfully, including when differences or warnings are present. Exit code `2` means the comparison failed. Comparison writes text to stdout and errors to stderr.

The reader accepts ordinary UTF-8 JSON files of up to 256 KiB for each address in the report, with an optional UTF-8 BOM. It checks the supported schema, one to 20 addresses that each appear once in canonical form without credentials, queries or fragments, a response origin that matches its address or the upgrade of that address from HTTP to HTTPS, thirteen unique known findings, resource keys and integer ranges. Missing fields, duplicate known fields, unsupported versions and invalid values are rejected. Unknown fields are ignored for display. Loaded reports cannot be exported by the app, so unsupported fields are not silently discarded during a rewrite. Keep the original file. No report history is stored automatically.

Use files in a directory you control. Reads are bounded even if a file grows, but filesystem operations have no deadline and are not isolated from another process changing the file during opening. A network-mounted file may involve filesystem traffic even though the app makes no HTTP request.

### Compare an audit with a baseline

A baseline is a report you saved earlier, for example from the last release. Comparing a new audit with it shows what changed and lets a CI job fail only when a warning is new:

```sh
secure-my-website https://example.com --json --output baseline.json
secure-my-website https://example.com --baseline baseline.json
```

The second command audits the site, then prints the comparison with the baseline instead of the full report. Exit code `0` means no new warnings, `1` means at least one, `2` means the baseline or the audit failed, and `3` means that an address of the current scan has no result. A scan of several addresses is compared address by address, as described in [Compare two saved reports](#compare-two-saved-reports). Warnings the baseline already had are counted in the output but keep exit code `0`, and so do new warnings that the project accepts. A warning is new when the baseline has no warning for that check with the same explanation. A different explanation, or a check the baseline did not record, counts as new.

The baseline is read before the token and before any request, so a missing or invalid file stops the run with exit code `2` and nothing is sent. To keep the new report as well, add a format and a file, for example `--json --output current.json`. The comparison still goes to stdout. To compare two files you already have, run `secure-my-website --report current.json --baseline baseline.json`.

The comparison works per check, not per value. A second rejected cookie with the same explanation as the first is not a new warning. Read the changed checks and the current report before you accept a run, and save a new baseline when you accept the current state.

In the desktop app, select **Compare with a saved report** after an audit. The saved report is shown first and this audit second, and each check with a warning the saved report did not have is marked **New warning**. After opening a report from a file, **Compare with another report** keeps the order in which you chose the files.

## Save a report

After a desktop audit, select **Save report** in the header of the result, then **HTML**, **Markdown** or **JSON**, and choose a new filename in the system dialog. Export uses the last completed result without another network request. HTML and Markdown use the current interface language.

The HTML report is one file to open in any browser, print or attach to a ticket. It follows the reader's light or dark system setting and prints light. It contains no scripts, fonts or images and loads nothing when opened. Its own Content-Security-Policy blocks any request. The Markdown report suits issues, pull requests and wikis. Values from the response are set as code, so they never turn into links or markup. Cancelling the dialog keeps your results. Starting another audit clears the previous result, including when the new audit fails.

In the CLI, combine `--output PATH` with `--json`, `--markdown` or `--html`. The parent directory must exist. Omit `--output` or use `--output -` to write to stdout. `--dry-run` prints a text plan without sending requests or creating files. With a report format it also requires `--output`. It exits with `0` for a valid plan and does not test network access, permissions or disk space.

Existing files, directories and links are never replaced. A report is prepared in memory within the current output limits for each address of the scan: 256 KiB for JSON, 512 KiB for Markdown and 1 MiB for HTML, including an explicitly included token. Markdown and HTML have larger budgets for translated explanations and HTML also carries its stylesheet. These are bounds for the current report, not a permanent cap on future audit features. The report is written to a temporary file in the destination directory and published only after the full content is written and synchronized. A failed write does not publish a partial report under the chosen filename. An abrupt shutdown can leave a temporary file. This does not guarantee filesystem durability after a power loss or protection against another process changing a shared destination directory. Use a directory you control.

JSON reports use schema version `3`. A report is a scan with `schemaVersion`, `authentication` and `entries`, one entry for each address in list order. An entry has `address` and either `report`, with the findings and settings of that address, or `failure`, with the message `key` and, when the HTTP/3 check ran after the failure, `initialOriginProbe`. A report of one address has one entry. Until the first release, the JSON format can still change in incompatible ways without a new schema version, and a report saved by an earlier development build may not open. Save a new report with the current build. Ignore unrecognized fields. `authentication: "none" | "bearer"` describes how the request was sent, not whether the token was accepted. JSON contains message keys, while HTML and Markdown include readable guidance without requiring the application's resources. Neither is a machine import format, and their layout can change between versions. Use JSON for automation. Reports retain warnings, review findings, stopped redirects and response status. The addresses, response origins, certificate, CSP, CORS and Permissions-Policy settings, cookie names and domains and software names in headers can identify private hosts. Each address keeps its scheme, host, port and path, because the report needs to tell the pages of one site apart. Queries, fragments, cookie values and other raw header values are omitted. A Bearer token is included only when explicitly selected for a file export. Review exports before sharing them.

## Audit with a Bearer token

In the desktop form, select **Bearer token** and paste the raw token into **Access token**, without the `Bearer ` prefix. Enter the exact HTTPS endpoint that should receive it. Several addresses can share one token when they all use the same scheme, host and port. Starting the audit clears the field. The token is not kept in React state or saved as a setting, and must be supplied again for another audit. Changing back to **No token** also clears the field.

The CLI accepts `--bearer-stdin`. Redirect a trusted secret source into stdin. It reads one line (LF or CRLF), or up to EOF, and rejects interactive terminal input. For example, in a POSIX shell with an existing access-controlled token file:

```sh
secure-my-website https://your-website.com/api/account --bearer-stdin --json < /path/to/token
```

Do not put the token itself in command arguments or shell history. There is no token argument or environment-variable option. Input is bounded to an 8192-byte raw token. The producer must finish the line or close its output. The network deadline starts after token input. `--dry-run` does not read stdin or validate the token.

Bearer requests use exactly one GET over verified HTTPS and **never follow redirects**, even to the same origin. There is no HTTP fallback. A redirect is reported so you can review the destination before explicitly auditing it. A JWT is treated as an opaque token, without decoding, signature validation, acquisition or refresh. Input follows the [RFC 6750 token grammar](https://www.rfc-editor.org/rfc/rfc6750#section-2.1).

HTTP 401 and 403 remain response reports with explicit explanations. They do not automatically cause exit code `2`. A 2xx response does not prove that the server accepted the token, and this feature does not test role or tenant authorization.

The Rust token type cannot be serialized, redacts debug output and marks its HTTP header sensitive. Owned input/build buffers are cleared on drop. This does not guarantee erasure of every copy in the webview, IPC, HTTP/TLS libraries, allocator, crash dump or swap. The desktop holds the token for the current successful audit in native memory until a new audit starts, another report is opened successfully or the app closes. To include it as plain text in a particular file, select **Include the Bearer token in this file as plain text** immediately before saving. The checkbox resets after each save attempt. In the CLI, add `--include-token` with `--bearer-stdin`, `--json` or `--markdown`, and a named `--output PATH`. Console output and ordinary exports omit it. Opening a JSON file ignores any exported token.

For a local target without contacting a third-party website:

```sh
cargo run --locked -p header-audit --example local_fixture
```

Copy the printed loopback address into the desktop app or CLI. It intentionally uses HTTP, so a transport warning is expected. To try a redirect loop, append `/redirect-loop` to the address. The audit stops with a message about a previously requested address. Stop the fixture with Ctrl+C.

Append `/no-content` to see the four HTML checks marked as not applicable on a 204 response, or `/not-modified` to see which policies need a full response after a 304.

## Request and data boundaries

- The header audit sends GET requests and drops response bodies. The optional HTTP/3 check sends a separate anonymous HEAD request.
- `--sitemap` reads the bodies of `robots.txt` and sitemaps, up to 512 KiB and 50 MiB each, without a token and only from the site searched. Entities declared inside a sitemap are never expanded. The pages found are checked by ordinary audits.
- No credentials unless an explicit Bearer token is provided. No cookies, environment/system proxy, automatic retries, JavaScript, third-party assets or telemetry.
- TLS certificate verification stays enabled. There is no option to disable it.
- An anonymous audit follows at most five redirects in total, within the same origin or from default HTTP to default HTTPS on the same host. Other hosts/ports and HTTPS downgrades are not followed. Bearer requests follow no redirects.
- If the audit starts with HTTP and reaches HTTPS, the transport check warns about the first unencrypted request. The other checks use the last response received, except cookies and software disclosure, which read every response of the audit. Starting directly at the HTTPS address lets you check that entry point separately.
- A redirect back to a URL already requested in the same audit stops the chain before another GET. The comparison includes the path and query and ignores the fragment. The desktop and CLI distinguish a repeated address from a chain that exceeds the redirect limit.
- A 15-second request-chain budget, five-second connection timeout, 128 header fields, 64 KiB total header names/values and 16 KiB per value. Application header limits do not claim to bound earlier allocations inside the HTTP library or total process RAM.
- Reports include each address with its path, the response origin, HTTP status, response protocol, HTTP/3 test outcome, counters and findings. They omit queries, fragments, cookie values and raw header values other than software names. No scan history is saved.

### Read the protocol results

When the regular HTTPS connection fails, an enabled HTTP/3 check can still test the host and port you entered. Its result appears beside the header audit error. In the CLI this goes to stderr with exit code 2. Header findings and export files require a response to the regular audit.

**Response protocol** is the HTTP version of the final response received by the header audit. On HTTPS the client offers HTTP/2 and HTTP/1.1. A site that supports several versions can use different protocols for different clients.

**Negotiated TLS** is the TLS version used to receive that final HTTPS response. For example, a report can show HTTP/2 over TLS 1.2. The audit offers TLS 1.2 and 1.3. A failed handshake stops the request before any HTTP headers or Bearer token are sent on that connection. The error identifies problems such as an expired certificate, a hostname mismatch or an untrusted issuer when the verifier provides enough information. Other certificate rejections have a general message.

**HTTP/3 availability** starts as **Not tested**. Select **Also check HTTP/3 availability** in the desktop app or add `--probe-http3` to a live CLI audit. For example:

```sh
secure-my-website https://your-website.com --probe-http3
```

The check sends HEAD to `/` over QUIC on the final HTTPS host and port. It uses certificate verification and sends no token, cookies, original path or query. It allows eight additional seconds, follows no redirects and does not probe alternate services or ports. Any final HTTP/3 response, including 403, confirms that the protocol worked from this machine. A timeout or connection failure leaves availability unconfirmed. The header audit can therefore show **HTTP/2** and **HTTP/3 confirmed** together. Saved reports include `http3Probe` and, when the app recognizes the protocol version, `httpVersion`. Otherwise the version shows as **Unrecognized version**.

Localhost and LAN targets are supported when explicitly entered. Bearer still requires a trusted HTTPS certificate for these targets. Inspect only targets you are authorized to assess. CSP script declarations and frame protection are inspected as described below. For HTML, the Permissions-Policy row shows the camera, microphone and geolocation allowlists. CORS is not validated through Origin probes or browser credential behavior. HSTS uses the existing bounded core parser, and repeated fields with unconfirmed ordering remain unassessed. No browser policy or preload lookup is performed.

### Details in each audit

| Check | Information in the report |
| --- | --- |
| HTTPS transport | HTTP-to-HTTPS upgrades, response protocol, negotiated TLS version, certificate expiry in UTC, issuer common name, counts of DNS/IP alternative names and up to 32 recognized names. |
| HSTS | Exact representable lifetime, subdomain coverage and the bare preload flag. A lifetime under six months calls for review. With preload declared, a positive lifetime below one year or missing subdomain coverage calls for review against the [submission requirements](https://hstspreload.org/#submission-requirements). |
| CSP | Counts of enforcing and Report-Only policies. Expand the row to see each numbered policy, declared sources, sandbox exceptions and secure request upgrade declarations. Concrete hosts, subdomain patterns and ports are shown. A wildcard, a nonce source and a hash source have separate labels. Omitted paths are marked. |
| X-Content-Type-Options | Shows the nosniff setting alongside the response's declared Content-Type, such as `application/json`. Missing, repeated and unrecognized declarations have separate labels. The collector reads response headers only. |
| Referrer-Policy | Last recognized value in a supported fallback list, potential cross-origin path disclosure, and the standard default when the header is missing. |
| Frame protection | Enforcing frame-ancestors, X-Frame-Options, and conflicts between simple same-origin and deny declarations. |
| Permissions-Policy | Read enforcing and Report-Only allowlists side by side for the camera, microphone and geolocation. See the declared HTTP(S) origins, subdomain patterns, `self`, wildcard (`*`) and empty lists (`()`). Each header has its own read status. Expand the row to read long lists. CLI, JSON and Markdown preserve both modes. |
| Cookies | Every Set-Cookie field of the audit's responses, redirects included, in the order received: name, whether it arrived over HTTPS, Secure, HttpOnly, SameSite, whether Domain shares it with subdomains, whether it is limited to one path, its lifetime, and whether browsers ignore or remove it. Cookie values are never recorded. |
| CORS | Exact supported allow-origin, credentials, Vary coverage and complete declared method/request-header lists, including custom names. Expose-Headers lists declared response-header names and explains wildcard and cookie restrictions. Max-Age shows the declared preflight cache lifetime. A preflight can receive different headers. |
| Cross-origin isolation | `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, the Report-Only form of each and `Cross-Origin-Resource-Policy`, each with what its value does, whether browsers ignore it and why. Report-Only rows appear only when the header was sent. |
| Outdated headers | Security headers in the final response that browsers dropped or that a newer header replaced: `X-XSS-Protection` with its setting, `Public-Key-Pins`, `Public-Key-Pins-Report-Only`, `Expect-CT` and `Feature-Policy`, each with what it still does. Header values are not recorded. |
| Software disclosure | Response headers that name the server software, its version or a component behind it, from every response of the audit. Values are shown for headers that name software, such as `Server: nginx/1.24.0`. Other headers only show that they were sent. |
| Response caching | What the final response lets the browser and shared caches, such as a CDN, do with it: not keep it, ask the server before each use, keep one copy per token, or reuse it for a declared number of seconds. Also the recognized Cache-Control directives and notes on unusual declarations. Judged for audits with a Bearer token, and for a final response that sets a cookie shared caches may give to other users. |

### HTML check applicability

CSP, Referrer-Policy, frame protection and Permissions-Policy checks apply to declared `text/html` and `application/xhtml+xml` responses. A single other supported media type, such as `application/json`, keeps these HTML checks not applicable. Missing, empty, repeated (even identical), combined or unsupported Content-Type declarations produce review findings instead. Wildcards and the unspecified `unknown/unknown` and `application/unknown` types also require review. A valid nosniff declaration with an undetermined media type receives review on responses that can carry a document. HTTPS, HSTS, CORS and outdated headers use their own evidence. Cross-origin isolation judges other response types by their resource policy, as described below. Stopped redirects still leave response-header checks unassessed.

HTTP 204 and 205 have no document to assess, even if the server declares HTML. The four HTML checks and cross-origin isolation are marked as not applicable. For HTTP 304, the audit lacks the stored response needed to interpret policy updates. All eight policy checks, including nosniff, CORS, cross-origin isolation and outdated headers, require review. Transport and HSTS use the observed connection and response. A zero Content-Length alone does not skip any checks.

Schema 3 reports can include `settings.contentType`. A recognized declaration such as `Text/HTML; charset=utf-8` is saved as `{"mediaType":"text/html"}`. Only the lowercased type and subtype are retained. Other possible values are `"missing"`, `"repeated"`, `"unsupported"` and `"limited"`. The last means the type/subtype exceeded 255 bytes. An omitted or null field means the report has no observation. Content-Type describes the format declared by the server. Checking whether the body matches that declaration requires inspecting the content.

The qualifier accepts ASCII media types with token or quoted parameters, using the [HTTP media-type syntax](https://httpwg.org/specs/rfc9110.html#media.type) within the existing header limits. It checks the entire value so a second declaration after a parameter is not hidden. It does not reproduce browser error recovery or MIME sniffing. A declaration does not establish the actual body format or browser behavior, and review does not mean the browser rejects the response. No body reads, requests or raw header values are added.

### Permissions-Policy declarations

The Permissions-Policy check reads up to 4 KiB per mode across its header fields. It records missing headers, invalid dictionary syntax and inspection limits separately for `Permissions-Policy` and `Permissions-Policy-Report-Only`. A bare `*` in a feature's allowlist covers all origins. For narrower lists the report keeps recognized sources and flags entries it could not interpret. A feature repeated across fields can leave that feature undetermined. URLs with credentials, paths or queries are excluded. Report-Only declares proposed restrictions for violation reporting. Browser support, reporting endpoints, report delivery, permission prompts and iframe inheritance require a browser test. [Permissions Policy header syntax](https://www.w3.org/TR/permissions-policy-1/#structured-header-serialization), [Report-Only semantics](https://www.w3.org/TR/permissions-policy-1/#report-only-header)

The check covers 23 features: camera, microphone, geolocation, screen capture, clipboard reading and writing, USB, HID, serial ports, Bluetooth, MIDI, accelerometer, gyroscope, magnetometer, fullscreen, autoplay, payments, WebAuthn sign-in and registration, screen wake lock, system sharing, storage access and window management. The table initially shows camera, microphone, geolocation and other declared features. Expand the Permissions-Policy row to see all checked features and full source lists. Undeclared does not mean blocked. Recognizing a directive does not establish browser support. The catalog follows the [W3C feature registry](https://github.com/w3c/webappsec-permissions-policy/blob/main/features.md) and [WebAuthn Permissions Policy integration](https://www.w3.org/TR/webauthn-3/#sctn-permissions-policy). Other feature names are outside this inspection.

Reports store these modes in the optional `settings.permissionPolicies` object. Its `enforced` and `reportOnly` entries are `"missing"`, `"invalid"`, `"limited"` or an object with `parsed` camera, microphone and geolocation settings. The `parsed.additional` map lists every further inspected feature by its directive name, and `"undeclared"` records an inspected feature without a declaration. All source lists in a mode share the existing size budget. Permission settings are never stored as `fact.permissions.*` entries. Large JSON exports use compact formatting when indentation would exceed the 256 KiB file limit.

### CSP declarations

In the desktop app, expand the CSP finding to see a table for each policy. Declared settings and their application have separate columns. Open **Interpretation notes** below a directive for its keyword interactions and limitations. These lists describe declarations, not confirmed permissions. Missing declarations, unavailable details and Report-Only notices stay visible. The same layout is used when opening a saved JSON report, and CLI and Markdown keep the full explanations.

Sandbox details recognize the 13 exception tokens in the [HTML sandbox vocabulary](https://html.spec.whatwg.org/multipage/iframe-embed-object.html#attr-iframe-sandbox). They summarize this declaration's requested restrictions on scripts, form submissions, origins, pop-ups, downloads and top-level HTTP(S) navigation. An empty `sandbox` declares no exceptions. Unrecognized tokens stay unassessed without retaining their contents. This is a declaration inventory, not a browser enforcement test or a combined policy evaluation. A sandbox exception does not override other CSP directives or browser rules. `sandbox` in Report-Only is entirely ignored and does not generate sandbox violation reports, as specified by [CSP3](https://www.w3.org/TR/CSP3/#directive-sandbox). It has no `default-src` fallback. The first declaration wins within each policy, including when empty. JSON inventories record it with `value.sandbox*` categories.

Compilation details distinguish `unsafe-eval` (JavaScript from text and WebAssembly) from `wasm-unsafe-eval` (WebAssembly only), using the [CSP3 compilation rules](https://www.w3.org/TR/CSP3/#directive-script-src). The report identifies the selected `script-src` or `default-src` list and flags compilation keywords in lists that do not apply. Adding the narrower keyword does not restrict the broader one. These are declarations, not execution tests. Actual Trusted Types enforcement and combined browser restrictions remain unassessed. JSON inventories record the narrower keyword as `value.cspWasmEval`.

When `'none'` appears alongside other expressions in a source list, the details explain that it does not cancel those expressions. A mixed list does not establish a complete block. If any expressions were not recognized, the explanation explicitly leaves their effect unassessed. This follows the [CSP source-list matching rule](https://www.w3.org/TR/CSP3/#match-url-to-source-list). The note applies only to the displayed directive in that policy, including Report-Only, and does not establish browser permissions. It also works with existing saved source categories, without new report fields. Repeated `'none'` alone does not trigger a mixed-list note.

For HTML responses, the CSP finding distinguishes empty fields, missing script source directives, partial script controls, script sources that allow any site (`*`, `http:`, `https:` or `data:`), and declarations containing `unsafe-inline` or `unsafe-eval`. `unsafe-inline` next to a nonce, a hash or `strict-dynamic` is not counted, because browsers ignore it there. A policy that limits scripts passes, and a policy that lets injected scripts run needs attention. The finding respects the first occurrence of each directive and the context-specific `script-src`/`default-src` fallbacks. Element and attribute directives do not supply the `unsafe-eval` check. Multiple nonempty enforcing policies receive a separate review result because permissions cannot simply be combined. These distinctions follow the [CSP3 processing model](https://www.w3.org/TR/CSP3/#directive-script-src).

When the selected list contains both `unsafe-inline` and a nonce or hash source, the details explain that the nonce/hash overrides `unsafe-inline` in CSP3. The note names the affected inline contexts: script elements, event handlers, style elements or style attributes. Nonces do not authorize attributes, and attribute hashes additionally require `unsafe-hashes` and matching content. This follows the [CSP inline matching rules](https://www.w3.org/TR/CSP3/#allow-all-inline). The audit recognizes nonce/hash syntax without keeping its payload or checking randomness, digest length or matches against page content. An override is not proof of successful authorization or complete blocking. Each policy and Report-Only list stays separate, and a more specific declaration stops fallback even when empty. The explanations also work with existing saved categories.

The inventory recognizes `unsafe-hashes`. For the selected event-handler and style-attribute lists, the details explain that this keyword enables hash matching, which still requires matching content. A separate note identifies lists without a recognized hash. When `unsafe-inline` allows broader inline content through that list, the report identifies the affected contexts. A hash match is not tied to a particular element. These explanations follow the [CSP attribute matching rules](https://www.w3.org/TR/CSP3/#match-element-to-source-list). They do not test attribute content, actual execution or `javascript:` navigations. Each policy and Report-Only list stays separate. JSON reports record it as `value.cspUnsafeHashes` for GUI, CLI and Markdown display.

When the selected script list contains `strict-dynamic`, the details explain its [CSP3 script rules](https://www.w3.org/TR/CSP3/#strict-dynamic-usage). Host sources, schemes, `*` and `self` do not authorize script loading through that list, and `unsafe-inline` is overridden. Parser-inserted scripts need a matching nonce or hash, with integrity metadata also required for external script hashes. Scripts created through APIs such as `createElement()` can load without matching the listed locations. `document.write()` does not receive that permission. A list without a recognized nonce/hash gets a separate note, without claiming that every script is blocked. Event handlers have their own explanation and do not inherit this permission. Notes follow the selected `script-src-elem` and `script-src-attr` lists or their fallbacks. They do not apply these script rules to styles, images or worker loading. Dynamic script URLs, content matches and actual execution are not tested. These explanations also work when reopening saved inventories, separately for each enforcing and Report-Only policy.

The CSP table also identifies `upgrade-insecure-requests`, including declarations with unexpected arguments. The directive requests secure transport for eligible requests in supporting browsers. It takes no arguments, and extra values neither select domains nor disable upgrading. Such values are flagged for review without retaining their contents. In Report-Only, this directive is ignored. These declarations do not prove that resources loaded over HTTPS, replace HSTS or establish an HTTP-to-HTTPS server redirect. See the [upgrade directive specification](https://www.w3.org/TR/upgrade-insecure-requests/#upgrade-insecure-requests). JSON inventories record it as `value.cspUpgrade` or `value.cspUpgradeArguments`.

The table recognizes `require-trusted-types-for 'script'` as a declared Trusted Types requirement for covered DOM operations, such as `innerHTML`. It distinguishes enforcement from Report-Only, which can report type violations without blocking them under that policy. Empty declarations and unrecognized tokens are identified. The keyword requires lowercase letters and single quotes. Other tokens do not cancel a recognized group or select domains. A default policy may convert strings before checking their type. The header does not prove safe sanitization or protection against every XSS issue. The separate `trusted-types` directive controls policy creation as described below. See the [Trusted Types specification](https://www.w3.org/TR/trusted-types/#require-trusted-types-for-directive). JSON inventories record it with `value.cspTrustedTypes*` categories.

For `trusted-types`, the table lists case-sensitive policy names and distinguishes `*`, `'none'`, `'allow-duplicates'`, empty declarations and unrecognized tokens. A wildcard permits any name under that declaration but does not permit repeated creation by itself. `'allow-duplicates'` adds no names and cannot replace an existing `default` policy. `'none'` alongside other entries does not override their permissions. Report-Only records proposed creation rules without blocking on their basis. Names are identifiers, not URLs or evidence that those policies exist. These observations do not assess policy code, sanitization or combined browser restrictions. [Trusted Types policy creation rules](https://www.w3.org/TR/trusted-types/#trusted-types-directive)

JSON policies with `trusted-types` may contain `value.cspPolicy*` categories and an optional `trustedTypesPolicyNames` array. The array must be nonempty, unique and present exactly when `value.cspPolicyNames` is recorded. Names retain their original case and must match the supported ASCII name grammar. Invalid tokens are omitted and flagged separately. Policy names are exported and may identify an application, so review reports before sharing.

Every present enforcing CSP remains a review finding. Keyword presence does not prove script execution or XSS, and keyword absence does not establish a strong policy. The inspector checks supported host-source syntax, sandbox, request upgrade and Trusted Types declarations but does not determine effective resource permissions, nonce quality, hash validity, runtime trust propagation, combined sandbox restrictions, Trusted Types policy safety, document policies or actual browser enforcement. Report-Only remains separate from enforcement.

Host details follow the [CSP host-source grammar](https://www.w3.org/TR/CSP3/#source-lists). For example, `https://*.images.example:8443/assets/` is shown as `https://*.images.example:8443 (path omitted)`. A missing scheme stays absent, explicit ports and trailing dots are preserved, and host and scheme casing is normalized. Paths are checked and discarded, not treated as permission for the entire host. Entries containing credentials, queries, fragments or unsupported syntax stay under other expressions without their raw contents. These declarations do not prove that a resource loads, that a host exists or that a numeric address or port will match in a browser. No requests are sent to the listed hosts.

Every policy has a `hostSources` map keyed by directive name. Each item contains `source` and the boolean `pathOmitted`. An empty map records inspection without a recognized host. The `value.cspHosts` category requires a corresponding nonempty list. Reports retain host details when reopened, and include them in CLI and Markdown output.

Expanded CSP details show which contexts use each declared source list, directly or through a fallback, and which have no source directive in that policy. This covers script elements, event handlers, stylesheets and style elements, style attributes, images, connections, fonts, media, objects, manifests, frames, workers, compilation, base URLs and form submissions. Resource selection follows the [CSP3 fallback order](https://www.w3.org/TR/CSP3/#directive-fallback-list). For example, script elements use `script-src-elem`, then `script-src`, then `default-src`. Workers try `worker-src`, `child-src`, `script-src` and `default-src`, without using `script-src-elem`. Compilation uses `script-src`, then `default-src`. A present empty or unrecognized source list stops the lookup, and lists are never merged. `frame-ancestors`, `base-uri` and `form-action` do not fall back to `default-src`.

Each policy also summarizes object and embed URL restrictions (`object-src`, falling back to `default-src`), base URL restrictions (`base-uri` only) and form submission URL restrictions (`form-action` only). The summaries distinguish a missing declaration, a list matching no URL, `'self'`, broad sources and listed hosts or patterns. Unassessed expressions remain marked for review. A host list is not automatically trusted, and a missing declaration in one policy does not negate another policy. These summaries follow the [object-src](https://www.w3.org/TR/CSP3/#directive-object-src), [base-uri](https://www.w3.org/TR/CSP3/#directive-base-uri) and [form-action](https://www.w3.org/TR/CSP3/#directive-form-action) rules. They cover URL matching declarations, not plugin content without a URL or observed browser enforcement. Form submissions and their redirects are not tested. JavaScript fetch and XHR requests use `connect-src`, not `form-action`. Report-Only summaries explicitly say they do not block. GUI, CLI and Markdown show them from existing saved categories, without new JSON fields or changes to saved findings.

These notes describe source-list selection, not effective browser permissions. They do not execute inline code, compile scripts, or evaluate the combined restrictions of multiple policies. Enforcing and Report-Only policies keep separate notes. GUI, CLI and Markdown derive the notes from recorded directive names, including when reopening an existing JSON inventory, without changing its saved findings or schema. A missing, unreadable or limited inventory does not produce inferred source coverage.

Each policy also shows ignored repetitions of recognized source directives, `sandbox`, `upgrade-insecure-requests`, `require-trusted-types-for` and `trusted-types`, with a count beside each repeated name. Directive names are compared without regard to ASCII case. The first declaration is kept even when empty, and later values are ignored, following the [CSP parsing rules](https://www.w3.org/TR/CSP3/#parse-serialized-policy). Identical declarations still count as repetitions. The same directive in another policy or in Report-Only is independent. Repeats of other directives are outside this check.

Every policy has a `duplicateDirectives` map from a recognized directive name to its positive integer repeat count, excluding the first declaration. Each key must also occur in `directives`. An empty map means no repeats of recognized directives were found. Counts share the existing directive budget within each header mode. Ignored values are not retained. Desktop, CLI and Markdown display the recorded counts without changing the saved assessment.

Script and frame checks share one bounded scan with the limits below. No raw policy values, nonce values or reporting URLs are retained in findings. No additional requests or dependencies are introduced. Saved reports are not reassessed.

### Frame protection

For HTML responses, the audit inspects enforcing `frame-ancestors` before considering `X-Frame-Options`. `default-src`, `frame-src` and report-only policies do not replace it. Repeated CSP fields and comma-separated policies restrict together, while the first `frame-ancestors` within each policy takes precedence over later duplicates. These distinctions follow the [CSP processing model](https://www.w3.org/TR/CSP3/#directive-frame-ancestors).

An empty source list, a single `'none'`, or a single `'self'` is recognized as a restriction. Other source lists need contextual review, even alongside `X-Frame-Options: DENY`. If no enforcing `frame-ancestors` is found, the existing single-value X-Frame-Options check applies. This is a bounded header assessment, not a browser embedding test or proof that clickjacking is impossible.

Enforcing and Report-Only headers each have a budget of 32 policy segments and 128 directive segments, including empty segments. Unsupported syntax or exceeding either limit marks that group's details as unavailable. The inventory also limits each group to 128 source categories across directives, 64 host projections and 2048 bytes of host text. Trusted Types policy names have a separate budget of 64 names and 2048 bytes per group. Identical projections and names are deduplicated within a directive. Reaching an inventory limit makes that group's details unavailable without discarding the other group or changing an independently assessed framing result. Nonce and hash labels identify the declaration only. Other source expressions and directives outside this check are marked separately. Reports omit raw policy strings, nonce and hash payloads, and reporting endpoints.

### Referrer policy

For a single HTML response header, the audit selects the last recognized Referrer-Policy value in a comma-separated fallback list. Unknown canonical tokens and empty segments do not replace a recognized value. This follows the selection rule in the [Referrer Policy draft](https://w3c.github.io/webappsec-referrer-policy/#parse-referrer-policy-from-header). Each of the eight recognized policies has its own explanation. Policies that permit the page path and query to reach other origins (`unsafe-url` and `no-referrer-when-downgrade`) produce a warning about potential disclosure, not a claim of an observed leak. Such warnings can produce the existing CLI exit code `1`.

Missing headers remain informational. Repeated fields require review because the collector does not confirm their wire order. A present field without a recognized value, noncanonical casing, unsupported syntax or more than 32 segments (including empty segments) also requires review. This bounded inspector supports lowercase, unquoted policy tokens and does not inspect document overrides, browser preferences or outgoing Referer headers. It retains no raw policy values and adds no requests or dependencies.

### CORS declarations

The audit distinguishes wildcard, literal `null` and a single canonical HTTP(S) origin, with or without `Access-Control-Allow-Credentials: true`. Repeated fields, unsupported origins and invalid credentials values receive specific review explanations and next steps. Missing origin and credentials fields remain informational. These checks use the existing response and send no Origin probes or preflights. They do not establish trusted callers, origin reflection, cache behavior, authorization or successful browser access.

Interpretation follows the [Fetch CORS rules](https://fetch.spec.whatwg.org/#cors-check). In particular, wildcard plus credentials is not evidence of data exposure. The literal `null` can represent distinct [opaque origins](https://html.spec.whatwg.org/multipage/browsers.html#concept-origin-opaque), so it does not identify one trusted site. Present configurations stay review findings, not a security pass.

Expanded details explain `*` in `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers`. Its wildcard meaning applies only when the browser request's credentials mode is not `include`. `Authorization` always needs an explicit entry in Allow-Headers for a preflighted request using it, even without browser credentials. The report identifies an observed explicit entry without treating it as proof of access or application authorization. These explanations use saved observations too, without changing their assessment. A preflight response may differ from the audited response. [Fetch preflight rules](https://fetch.spec.whatwg.org/#cors-preflight-fetch)

Origin parsing supports canonical HTTP(S) origins up to 4096 bytes, with no wildcard host patterns. Other representations remain unassessed. Reports retain supported origins and declared exposed response-header names, but not raw CORS fields or response-header values. Opening a saved report preserves its assessment instead of running the new rules.

`Access-Control-Expose-Headers` details distinguish a missing field, an empty list, invalid syntax and an inspection limit. Repeated fields are combined, names are lowercased and duplicate names are removed. The table lists custom names as well as standard names. These names may identify an application and are included in exports. Values of the named headers, including cookies, are not copied by this observation.

The `*` declaration covers response-header names only when the browser request's credentials mode is not `include`. With `include`, it is a literal header name. The inspector does not infer this mode from `Access-Control-Allow-Credentials` or its own authentication setting. `Set-Cookie` and `Set-Cookie2` remain hidden from scripts even if named or covered by `*`. The standard CORS-exposed response headers (`Cache-Control`, `Content-Language`, `Content-Length`, `Content-Type`, `Expires`, `Last-Modified`, `Pragma`) do not require Expose-Headers. All of these rules still depend on successful CORS access. This audit records declarations and does not test script access. See the [Fetch response-header rules](https://fetch.spec.whatwg.org/#http-access-control-expose-headers).

Optional JSON `settings.corsExposure` is `"missing"`, `"invalid"`, `"limited"` or `{"names": [...]}`. An empty names array records a present empty list. Imported names must be unique lowercase ASCII HTTP header names, with at most 64 names and 2048 bytes in total. Live inspection also limits comma-separated segments to 64, including empty and duplicate entries. Invalid syntax or a limit discards the whole list, with no partial names presented as complete. Stopped redirects and 304 responses do not produce this observation.

Optional `settings.corsRequests` contains `methods` and `headers`, each using the same state or names shape. Method names preserve case, so `GET` and `get` remain distinct. Request-header names are lowercase and compared without regard to case. Both lists include custom names, preserve first occurrence order and use the same per-list budgets as Expose-Headers. Values of the named request headers are not collected. These are declarations from the audited response, not proof that a method works or a preflight succeeds.

Optional `settings.corsMaxAge` records `Access-Control-Max-Age` as `"missing"`, `"invalid"`, `"repeated"`, `"exceedsRange"` or `{"seconds": "600"}`. Seconds are canonical decimal strings from 0 through 18446744073709551615, so JavaScript does not round large values. Larger digit-only declarations are reported as outside the inspection range, not as invalid syntax. Repeated fields are not combined or selected. The GUI, CLI and Markdown show the same declaration and limitations.

This is a declaration from the audited response, without an OPTIONS preflight test. Zero declares immediate expiry of a preflight cache entry, not that every request needs a preflight. Browsers can cap the lifetime or remove entries earlier. Invalid syntax does not predict a browser's fallback, for example Chromium treats negative values as zero. The audit does not measure browser caching or the page's HTTP cache. Interpretation follows the [Fetch preflight algorithm](https://fetch.spec.whatwg.org/#cors-preflight-fetch) and notes the [Chromium implementation](https://chromium.googlesource.com/chromium/src/+/main/services/network/cors/preflight_result.cc).

### Cross-origin isolation

The cross-origin isolation check reads the opener policy (`Cross-Origin-Opener-Policy`, COOP), the embedder policy (`Cross-Origin-Embedder-Policy`, COEP), the Report-Only form of each and the resource policy (`Cross-Origin-Resource-Policy`, CORP) in the final response. It reads them the way the [HTML standard](https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-opener-policies) and the [Fetch standard](https://fetch.spec.whatwg.org/#cross-origin-resource-policy-header) tell browsers to read them. Only the site team knows whether a page needs isolation, so a missing header is never a warning and the check never changes the CLI exit code.

For an HTML page:

- **Worth a look** when browsers ignore a declared header. A value must be one the header accepts, written exactly in lower case and without quotes, and each header must be sent once. Browsers join repeated fields into one value and then ignore it. The opener and embedder policies also need HTTPS or localhost.
- **In order** when COOP is `same-origin`, `same-origin-allow-popups` or `noopener-allow-popups`, so pages of other sites that open the page cannot reach its window. With `same-origin` and a COEP of `require-corp` or `credentialless`, the result says the page is isolated from other sites, which also allows features such as `SharedArrayBuffer`.
- **Information** when there is no COOP or it is `unsafe-none`, the default. A page of another site that opens this page, or that this page opens, keeps a reference to its window.

COOP and COEP apply to pages, so other responses, such as JSON, are judged by CORP alone: **In order** for `same-origin` or `same-site`, **Information** without CORP or with `cross-origin`, and **Worth a look** when browsers ignore it. A response with an undetermined Content-Type calls for review, and HTTP 204 or 205 makes the check not applicable. Report-Only headers apply nothing, so they never change the result unless browsers would ignore them. Reporting endpoints are not recorded. The audit does not test browser behavior.

Optional JSON `settings.isolation` has `opener`, `openerReportOnly`, `embedder`, `embedderReportOnly` and `resource`. Each is `"missing"`, `"repeated"`, `"unrecognized"` or `{"value": "same-origin"}` with the value the header applies. `secureContext` is `false` when the final response came over HTTP to a host other than localhost, where browsers ignore COOP and COEP.

### Outdated headers

The outdated headers check looks in the final response for the security headers that the [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) lists as deprecated. `Pragma`, also on that list, is covered by the response caching check.

- **Worth a look** when `X-XSS-Protection` turns on the old browser filter against cross-site scripting with `1`, `1; mode=block` or a value the check cannot read. Current browsers ignore the header: Chrome dropped it in version 78, Edge in 17 and Safari in 15.4, and Firefox never had it. In the older browsers that had it, the filter itself could open a safe page to attacks, so the [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html#x-xss-protection) recommends sending `0` or nothing and using a Content-Security-Policy that does not allow inline scripts instead.
- **Information** when the response sends `Public-Key-Pins`, `Public-Key-Pins-Report-Only`, `Expect-CT` or `Feature-Policy`. No current browser uses the first three. `Feature-Policy` is the old name of `Permissions-Policy`. Chromium browsers still read it and `Permissions-Policy` wins when both are sent. The Permissions-Policy check does not read it.
- **In order** when none of these headers is sent, or when `X-XSS-Protection: 0` is the only one.

These headers do nothing in current browsers, so the check never warns and never changes the CLI exit code. A header sent more than once is noted, because browsers join the values into one that they may not understand. The check reads `X-XSS-Protection` with the syntax that [MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-XSS-Protection) documents, not by running an old browser.

Optional JSON `settings.legacy` is present when the response sends one of these headers. `headers` lists their names in the order above, and `xssProtection` has `modes`, the distinct settings in the order sent (`"off"`, `"filter"`, `"block"` or `"unreadable"`), and `repeated`, which is `true` when the header was sent more than once. Header values, such as report addresses, are never kept.

### Cookies

The cookies check reads every `Set-Cookie` field of the audit's responses, including redirects, because a browser stores cookies from each of them. It follows the processing rules of [draft-ietf-httpbis-rfc6265bis-22](https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html). Expand the row to see one line per cookie and notes on what each setting means.

- **To fix** when browsers ignore a cookie, for example `SameSite=None` without `Secure`, a `Domain` that does not match the host, or a `__Host-` name without `Secure`, `Path=/` and no `Domain`. Each ignored cookie names its reason. A cookie set over plain HTTP, or set over HTTPS without `Secure`, also needs attention, because it can travel unencrypted.
- **Worth a look** when scripts can read a cookie (no `HttpOnly`), when `SameSite` is missing, unrecognized or `None`, or when `Domain` shares the cookie with every subdomain. Whether that matters depends on what the cookie is for, so the audit does not guess from its name.
- **Information** when the responses only remove cookies, and **In order** when every kept cookie has `Secure`, `HttpOnly` and `SameSite=Lax` or `Strict` and stays on this host.
- **Not applicable** when no response set a cookie. Cookies that scripts set, or that appear after login or on other pages, are not observed.

A cookie warning makes the CLI exit with code `1`, like any other warning. Lifetimes over 400 days are shown as the 400 days browsers keep. Unreadable `Expires` or `Max-Age` values are noted, because browsers ignore them. The audit does not use the public suffix list, so a `Domain` such as `co.uk` is shown as shared with subdomains. `Partitioned` and `Priority` are not assessed.

Optional JSON `settings.cookies` has `observed`, the number of fields seen, and `records`, the first 24 fields in the order received within 2048 bytes of names and domains. Every field still counts toward the result. A record keeps the name when it is printable ASCII of up to 64 bytes, the channel, the effect (`session`, `persistent` with `seconds`, `removal` or `rejected`), `secure`, `httpOnly`, `sameSite`, the matching `domain`, whether the path is the root, its status and a list of note keys. Values, paths and unmatched domains are never kept.

### Software disclosure

The software disclosure check looks for the response headers that the [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) recommends removing, such as `Server`, `X-Powered-By` and `X-AspNet-Version`, in every response of the audit, redirects included. [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4) asks servers not to send needlessly detailed `Server` values.

- **Worth a look** when a header shows a version, such as `nginx/1.24.0` or `PHP/8.3.6`. A version helps others look up known flaws, but it does not prove one, because fixes are often applied without changing the version. Hiding it does not fix anything either, so the check never warns and never changes the CLI exit code.
- **Information** when headers only name software, such as `Server: cloudflare`, or show that a component such as a proxy, cache or monitoring agent is in use.
- **In order** when none of these headers is sent. Error pages and page content can still name the software, and they are not checked. To see the headers of an error page, inspect an address that returns one.

A header that names software keeps its value when it is printable ASCII of up to 256 bytes. Longer values and other characters are counted but not shown. Other headers, such as tracing, cache and backend headers, keep only their name, because their values can contain internal host names, addresses or paths. The same header with the same value is listed once, and a header sent only by a redirect is marked. `Via` is not checked, because HTTP requires proxies to send it.

Optional JSON `settings.disclosure` has `observed`, the number of distinct headers seen, and `records`, the first 24 in the order seen within 2048 bytes of values. Every header still counts toward the result. A record has the `header` name as the OWASP list spells it, the `value` or `null`, what it `reveals` (`version`, `software` or `component`) and `finalResponse`, which is `false` when only a redirect sent it.

### Response caching

The response caching check reads `Cache-Control`, `Expires`, `Date`, `Vary` and `Pragma` of the final response and shows what they let two kinds of cache do: the user's browser, and shared caches such as a CDN or a proxy that serve many users. It follows [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html). The audit does not read the response body, so it cannot tell whether a response holds personal data. Two signs mark a response as one user's: a request with a Bearer token, and a final response that sets a cookie the browser keeps. Without either sign, the check is not applicable and the details still show what the response lets caches do.

With a token:

- **To fix** when shared caches may keep the response and give it to other users without asking the server. RFC 9111 lets a shared cache reuse a response to a request with a token only when `public`, `s-maxage` or `must-revalidate` allows it.
- **Worth a look** when a shared cache may keep a copy but uses it only for the same token (`Vary: Authorization`) or after the server confirms it, or when the browser may keep the response because it lacks `no-store`. [ASVS 5.0](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x23-V14-Data-Protection.md) requirement 14.3.2 asks for `no-store` on responses with sensitive data.
- **In order** when `no-store` applies, or when no cache may keep the response.
- **Not applicable** when the server refused the token with 401 or 403.

Without a token, when the final response sets a cookie:

- **Worth a look** when shared caches may keep the response with its cookie. RFC 9111 section 7.3 notes that `Set-Cookie` does not stop caching, so a cache can send the same cookie to other users. This applies when the cache uses its copy without asking the server, and also when it asks first, because after a `304 Not Modified` answer it sends the stored headers again.
- **In order** when shared caches must not keep the cookie, for example with `no-store`, `private`, a status code that is not cached by default, or `private="Set-Cookie"`, which keeps only the cookie out of shared caches.

The cookie result never needs attention, because the audit cannot tell whether the cookie names a session or only a setting such as a theme, or whether a CDN adds its own cookie to every response after its cache. Removed and rejected cookies do not count. `no-cache="Set-Cookie"` lets caches send the cookie only after the server confirms the copy. `Vary: Cookie` does not help, because the next visitor without a cookie matches the stored response. A final `304 Not Modified` response with either sign is reviewed, because it updates a stored response the audit cannot see.

A caching warning makes the CLI exit with code `1`, like any other warning. `no-store` together with `must-understand` does not count, because caches that know the status code ignore `no-store` then. A `private` or `no-cache` directive that lists header fields limits only those fields. Unreadable lifetimes count as already expired, and a repeated lifetime uses its first value. `stale-while-revalidate` adds to the time a cache uses its copy before asking the server. `Pragma: no-cache` does not stop a browser from keeping a copy. Redirect responses, service workers and the browser's back and forward cache are not checked.

JSON `settings.cache` has `directives`, the recognized `Cache-Control` directive names in the order sent, `otherDirectives`, the number of directives the app does not know, `browser` and `shared`, each `"notStored"`, `"afterCheck"`, `"perToken"` (shared caches only), `"heuristic"` or `{"reuses": "<seconds>"}`, `sharedCookie`, present when the final response sets a cookie the browser keeps, with what shared caches may do with that cookie in the same values as `shared`, and `notes`, a list of note keys. Directive values and unknown directives are never kept.

## Code layout

| Component | Responsibility |
| --- | --- |
| `src/` (`audit-core`) | Dependency-free `no_std` lifecycle, bounded header/response models and HSTS parser |
| `crates/header-audit/` | Shared HTTP collection, rules, report schema, bounded JSON viewing, JSON/Markdown/HTML exports, terminal text and text resources |
| `apps/cli/` | CLI arguments, text/JSON output and exit codes |
| `apps/desktop/` | Tauri backend and typed React interface; no target-site rendering |
| `resources/` | Shared English keys and Polish GUI translations, the colour palette and design values, status glyphs and the HTML report stylesheet |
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

The desktop app has a hidden component catalogue for checking every control in every state, with long translations and extreme values. Start the built app with `--component-catalog`, or open `#catalog` in the Vite preview. A view test fails on colour, size or timing values written outside `resources/tokens.css` and `resources/palette.css`, and a contrast test checks the palette against WCAG ratios.

The integration tests use local HTTP and HTTPS fixtures. Ephemeral test certificates are trusted only by the test client, without changing system trust. Tests check real Bearer requests, refusal of redirects and untrusted TLS, bounded token input, token-free reports, HTTP 401/403 context, anonymous redirect budgets, completion without body reads, rule semantics, CLI exit codes, translation keys and basic UI design conventions. Public checks do not require private development tools or caches. CI runs the build/test workflow on Windows, Linux and macOS.

## License

[GPL-3.0-only](LICENSE). Dependency notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). No installer or official binary release is published yet; complete target-specific distribution notices must accompany any future release.
