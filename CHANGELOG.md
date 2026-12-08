# Changelog

## Unreleased

### Changes

- The desktop app remembers the language you choose in the top bar and opens in it next time. Until you choose one, it opens in the language of your system when that is English or Polish, otherwise in English. The choice is kept in a small settings file in your user settings folder, and the app says so when it cannot save it.

- On Windows, the desktop app window opens centred on the screen and fits above the taskbar. On a smaller screen it opens smaller, down to its minimum size, instead of reaching under the taskbar. The save dialog suggests `secure-my-website-report` as the name of a saved report instead of `header-audit`.

- Results now match how serious each finding is, in line with the scoring of the Mozilla HTTP Observatory:
  - A Content Security Policy that limits scripts passes. A policy that lets injected scripts run needs attention: `unsafe-inline` without a nonce, a hash or `strict-dynamic`, a script source of `*`, `http:`, `https:` or `data:`, no script directive at all, or an empty policy. `unsafe-inline` next to a nonce, a hash or `strict-dynamic` no longer counts, because browsers ignore it there.
  - HSTS with a `max-age` under six months calls for review.
  - An `http://` address that moves to HTTPS passes. Whether that first request is protected is the HSTS result.
  - `frame-ancestors` that allows `*`, `http:` or `https:` needs attention, because any site can embed the page, even when `X-Frame-Options` says otherwise. A list of named sites passes.
  - `Access-Control-Allow-Origin: null` with credentials needs attention, because any site can send requests from a sandboxed frame whose origin is null. One named origin without credentials, and `Access-Control-Allow-Credentials` without `Access-Control-Allow-Origin`, are information.
  - A Permissions-Policy that restricts a checked browser feature passes. A policy that restricts none of them, or only reports, is information, like a missing one.

  Because some results changed, a CLI run or a `--baseline` comparison can end with a different exit code than before.

- Results are explained in plain words, for people who see the program for the first time. Each result says what it means for visitors and, for a problem, what could go wrong. The next step names the header and the value to send, such as `Strict-Transport-Security` with `max-age=31536000`. A result that could not be judged still says so.

- Within each status, the most serious problems now come first, in the desktop app, in HTML and Markdown reports and in the CLI. A missing HTTPS connection comes before cookies without encryption, which come before a missing Content Security Policy, and so on, in line with how much the Mozilla HTTP Observatory deducts for each problem. Checks of the same weight keep their usual order.

- Results are easier to read for someone who sees the program for the first time. The result of each address opens with one sentence that says whether the site is in order, then lists up to three problems to fix first. Checks come in groups: To fix, Worth a look and In order. Results that need nothing, information and not applicable, wait folded under Nothing to do. Only a problem or a setting worth a look says what to do, also when two reports are compared. Technical details, such as the response facts and what each check saw, are folded in the desktop app and in HTML reports and come at the end of Markdown reports and CLI text. Folded parts of an HTML report open with a click and need no script.

  Three status names change: Attention needed is now To fix, Review is now Worth a look and Passed is now In order. JSON reports keep the same status values. The desktop app no longer filters results by status, because the groups take its place. `--status` in the CLI still shows the checks of one status.

  The overview of a scan of several addresses counts each address in the same groups. A warning that the project accepts is no longer among the problems to fix first in the desktop app and in CLI text. The opening sentence still takes it into account, because the page still has the problem, and a line under it says how many warnings of the page are accepted.

- GitHub and Donate in the top bar of the desktop app open the project's repository and its support page in the browser. When no browser starts, the window shows the address to open by hand. The About screen now describes the program as it is: up to 20 addresses in one scan, finding pages in sitemaps or a file, and every check by name, with what each one looks at behind its information icon.

- A new icon: a peanut in its shell, on both programs, in the top bar of the desktop app and at the top of HTML reports. Windows shows a simpler drawing at small sizes, so the icon stays clear in the taskbar.

- Both programs describe themselves on Windows. File properties show the product, the version, the author and the copyright, and the About screen of the desktop app names the author. `secure-my-website --version` prints the version of the program, of the report format and of the project file format.

- The desktop app has a new look. Azure replaces violet as its colour, and the review status is now violet. Explanations wait behind information icons beside labels and titles, so the form shows only what to fill in. Buttons have fixed places: opening and saving a project and opening a report are in the top bar, saving and comparing a result are in the header of the result, and the main action of a form is at its bottom right.

- Find the pages to scan in a sitemap. `--sitemap ADDRESS` reads the sitemaps of a site, `--pages-from FILE` reads a sitemap, CSV or text file, and the CLI checks a suggested sample of up to 20 pages: the home page and one page from each section and level of the site. `--save-url-list FILE` saves every page found as an address list to edit and check with `--url-list`, which now reads files up to 8 MiB. Entries of a CSV or text file that are not UTF-8 are skipped and counted.

- The desktop app finds pages too. Find pages under the address fields searches a site or opens a sitemap, CSV or text file, then lists the pages found by section with the suggested sample selected. Filter the list, choose up to 20 pages and use them as the addresses of the scan.

- Keyboard shortcuts of the built-in browser no longer work in the desktop app window on Windows. F5 and Ctrl+R no longer reload the window and clear the results. Find on page (Ctrl+F) and print (Ctrl+P) are off as well. Copy, paste and the other text editing shortcuts keep working.

- Accept a known warning in a project, with a reason and an optional last day. An accepted warning stays in every report, but a CLI run of the project does not fail because of it until its last day. In the desktop app, accept a warning from its details in the results, and remove it from the list in the form. Project files can now be up to 1 MiB.

- Save a scan as a project. A project file keeps the addresses, the access mode and the HTTP/3 option, never the token or results. The desktop app opens and saves projects from its top bar, and the CLI runs one with `--project FILE` and writes one with `--save-project FILE`. `--dry-run` now also works without `--output` and checks the addresses or the project.

- Building from source now uses Rust 1.100.1 and Node.js 26.13.1. The desktop app uses Tauri 2.13.0, and the other dependencies are on their latest stable releases.

- JSON reports use schema version 3. Until the first release, the format can change in incompatible ways without a new schema version, and reports saved by an earlier development build may not open.

- Compare an audit with a baseline. `--baseline PATH` compares a new audit, or a report opened with `--report`, with a report saved earlier. The CLI exits with `1` only when a check has a warning the baseline did not have with the same explanation, so a CI job can fail on new problems while known ones are tracked. A missing or invalid baseline stops the run before any request. In the desktop app, an audit result can be compared with a saved report, and every comparison marks new warnings.

- New cookies check. Every `Set-Cookie` field of the audit's responses, redirects included, is listed with Secure, HttpOnly, SameSite, where the browser sends it and how long it lives. When browsers would ignore a cookie, the report says why. Cookie values are never recorded. A cookie warning makes the CLI exit with code `1`, like any other warning.

- New software disclosure check. Response headers that name the server software, its version or a component behind it, such as `Server`, `X-Powered-By` or tracing and cache headers from the OWASP Secure Headers Project list, are listed from every response of the audit, redirects included. A version calls for review but never makes the CLI exit with `1`, because a version alone does not prove a flaw. Values are kept only for headers that name software, up to 256 characters. Markdown and HTML reports now also explain what the cookie and software checks cover when they found nothing.

- New response caching check. It shows what the final response lets the browser and shared caches, such as a CDN or proxy, do with it, read from `Cache-Control`, `Expires`, `Date`, `Vary` and `Pragma`. For an audit with a Bearer token, a response that shared caches may give to other users needs attention, and a response the browser may keep without `no-store` calls for review. Without a token, a final response that sets a cookie calls for review when shared caches may keep it with that cookie and send the cookie to other users, and passes when they must not. Otherwise the check only describes the caching, because the audit cannot tell whether the response holds personal data.

- New outdated headers check. The final response is checked for the security headers that the OWASP Secure Headers Project lists as deprecated: `X-XSS-Protection`, `Public-Key-Pins`, `Public-Key-Pins-Report-Only`, `Expect-CT` and `Feature-Policy`. An `X-XSS-Protection` value that turns on the old browser filter calls for review, because in older browsers the filter could itself open a safe page to attacks. The other headers are information, and `X-XSS-Protection: 0` passes. The check never makes the CLI exit with `1`. Header values are not recorded.

- New cross-origin isolation check. It reads `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, the Report-Only form of each and `Cross-Origin-Resource-Policy` in the final response and says what each value does. A header that browsers ignore, because of its value, a repeat or a page without HTTPS, calls for review. An HTML page passes with an opener policy that keeps other sites away from its window, and the result says when the page is isolated from other sites. Other responses are judged by the resource policy alone. A missing header is information, so the check never makes the CLI exit with `1`.

- Check several addresses at once. One scan checks up to 20 addresses one after another and writes one report. In the desktop app, add address fields or paste a list with one address per line, follow which address is being checked and stop the scan after the current address. The result lists every address with its statuses. In the CLI, give several addresses or a file with `--url-list`. When an address fails, the scan continues, the report says why that address has no result and the CLI exits with the new code `3`. Comparisons and `--baseline` match the addresses of two reports. A token can be used when every address is on the same HTTPS site.

- Reports now keep the path of each address, so the pages of one site can be told apart. Queries and fragments are still left out. A JSON report is a scan with one entry for each address, also when it has one address.

- JSON reports and the report reader now allow up to 256 KiB for each address, so the largest audit still saves as readable JSON.

- The desktop app has a new interface. Results open with the response facts and one counter per result that also filters the list. Checks come problems first, and each opens in place with what was seen, what it means and the next step. Statuses are a shape, a word and a colour, so they stay distinct without colour. The window title bar is dark and the app has a new icon.

- New HTML report. Select **HTML** under **Save report** in the app or use `--html` in the CLI. The file opens in any browser without loading anything, follows the reader's light or dark setting and prints light.

- The Markdown report has a new layout: response facts, a summary of results and a table of checks, then one section per check. Values from the response are set as code. Its headings and order changed, so use JSON for automation.

- CLI text output lines up the response facts, shows checks with problems first and marks each result with a glyph and a word. Colour appears only in a terminal that shows it and never when `NO_COLOR` is set or output is redirected. The comparison of two saved reports shows both responses side by side.

- The desktop results table shows the declared media type beside nosniff. The CLI and saved reports also show whether Content-Type was missing, repeated or unreadable.

- CORS details show the declared preflight cache lifetime from `Access-Control-Max-Age`, including zero, invalid syntax, repeated fields and values beyond the inspection range. JSON preserves the observation when reopened. Explanations distinguish the declaration from actual browser caching.

- CORS details show all declared methods and request-header names, including custom entries such as PROPFIND and X-CSRF-Token. Method names retain their case. Missing, empty, invalid and limited lists are distinguished in the app, CLI, Markdown and reopened JSON reports.

- CORS details explain wildcard method and request-header declarations, including the explicit Authorization entry required even with `*`. The app, CLI, Markdown and reopened JSON reports distinguish these declarations from verified browser access.

- CORS details show the response-header names declared by Access-Control-Expose-Headers, including custom names. Explanations distinguish wildcard behavior from browser credential settings and identify cookie headers that remain hidden from scripts. The app, CLI, Markdown and reopened JSON reports preserve these details without copying response-header values.

- CSP details list Trusted Types policy names and explain wildcard permissions, repeated creation and mixed `'none'` entries. Report-Only remains separate. The app, CLI, Markdown and reopened JSON reports preserve the same names and explanations.

- CSP details show the Trusted Types requirement, empty declarations and unrecognized tokens. Enforcement is distinguished from Report-Only. Explanations identify the covered operations and the limits of a header check. The app, CLI, Markdown and reopened JSON reports show the same details.

- CSP details show `upgrade-insecure-requests`, unexpected arguments and ignored Report-Only declarations. Explanations distinguish requested browser upgrades from HSTS, server redirects and verified HTTPS availability. These details appear in the app, CLI, Markdown and reopened JSON reports.

- CSP details show sandbox exceptions and the requested restrictions on scripts, forms, origins, pop-ups, downloads and top-level navigation. Report-Only sandbox is clearly marked as ignored. Unrecognized tokens remain unassessed. The app, CLI, Markdown and reopened JSON reports show the same information.

- CSP details summarize form submission URL restrictions for each policy, including missing `form-action`, lists matching no URL, allowed source patterns and settings needing review. Report-Only remains clearly marked as not blocking. These summaries appear in the app, CLI, Markdown and reopened JSON reports.

- CSP details summarize object and embed URL restrictions and base URL restrictions for each policy. The summaries identify the selected directive, missing restrictions, lists matching no URL, broad sources and cases needing review. Report-Only is clearly marked as not blocking. The desktop app, CLI, Markdown and reopened JSON reports show the same distinctions.

- Desktop CSP details use a separate table for each policy, with declared sources and source-list selection in separate columns. Expand a directive's interpretation notes when needed. Inspection limits, missing declarations and Report-Only remain visible.

- CSP details distinguish JavaScript string compilation from WebAssembly permission. They identify the applicable directive, explain overlapping keywords and flag keywords placed in other lists. GUI, CLI, Markdown and reopened JSON reports show these details without claiming that code execution was tested.

- CSP details recognize `unsafe-hashes` and explain its role for event handlers and style attributes. Notes identify missing hash sources and broader `unsafe-inline` permission without claiming that page content was checked. GUI, CLI and Markdown show the details, and JSON retains the new category.

- CSP details explain how `strict-dynamic` changes script source checks, dynamic script loading and event handlers. A separate note identifies lists without a recognized nonce or hash. These notes are available in the desktop app, CLI and Markdown, including reopened JSON reports.

- CSP details explain when nonce or hash sources override `unsafe-inline`, with the affected script, style and attribute contexts named beside the selected directive. Attribute-specific limits are explained separately. The desktop app, CLI and Markdown show these notes for both new audits and reopened JSON reports.

- CSP details now explain when `'none'` appears alongside other source expressions, so a mixed list is not mistaken for a complete block. Unrecognized expressions remain explicitly unassessed. Explanations appear beside each affected directive in the desktop app, CLI and Markdown, including reopened JSON reports.

- See ignored repetitions of recognized CSP directives in each enforcing and Report-Only policy. Counts identify the repeated names while the displayed settings keep the first declaration. JSON reports retain these details for reopening.

- See which CSP directive supplies the source list for scripts, images, connections and other resource types. Details distinguish direct settings, fallbacks such as `default-src`, and missing source directives within each policy. The same explanations appear in the desktop app, CLI and Markdown, including for saved JSON inventories.

- Markdown reports can now contain up to 512 KiB of detailed explanations. Exports that exceed their limit fail without publishing a partial report.

- See concrete hosts and subdomain patterns in each CSP source directive, separately for enforcing and Report-Only policies. Reports preserve declared schemes and ports, mark omitted paths and exclude nonce values, hash payloads and reporting endpoints.

- Inspect 23 Permissions-Policy features in both enforcing and Report-Only headers, including clipboard access, screen capture, devices, sensors, payments and WebAuthn. See declared settings immediately and expand the row for every checked feature. JSON, Markdown and CLI reports keep the same details.

- Compare enforcing and Report-Only Permissions-Policy settings side by side. Each mode shows its own missing, unreadable or oversized header status, and saved reports retain both. Large JSON exports use compact formatting to keep the full report within the file limit.

- See which origins a page lists for the camera, microphone and geolocation, including subdomain patterns. Expand the Permissions-Policy row for long lists. The CLI and saved reports include the same addresses and flag entries the audit could not interpret.

- See each enforcing and Report-Only CSP separately. Expand the CSP row to inspect a policy's source directives, including wildcard, nonce and hash declarations. Saved JSON reports, Markdown and the CLI keep the same policy boundaries.

- See the negotiated TLS version in the HTTPS row. When verification fails, the audit can identify an expired or not-yet-valid certificate, a hostname mismatch, an untrusted issuer or a revoked certificate.

- Save detailed settings for the eight existing checks in JSON and Markdown. Review certificate expiry and names, Permissions-Policy allowlists, CSP sources, HSTS preload requirements, frame header disagreements and CORS declarations in the desktop app or CLI.
- Optionally include the request's Bearer token in a specific JSON or Markdown file. Ordinary exports and console output omit it. Opening a saved file never restores a credential.

- Read audit results in a table with separate columns for the check, observed state, setting and assessment. Reports now show the actual response protocol. An optional anonymous HTTP/3 test checks the final HTTPS host and port separately in both the desktop app and CLI.

- See the observed setting and assessment for each check before expanding it. Live audits show the HSTS duration and subdomain flag, recognized frame restrictions and missing, invalid or repeated nosniff fields. Saved reports show the settings supported by the recorded findings.
- Compare two saved JSON reports offline in the desktop app or with `--report first.json --compare second.json`. See which checks changed, along with each response's origin, HTTP status, authentication mode and redirect count. A completed comparison returns exit code 0 even when findings differ.
- CLI text reports now explain when the server returned a non-success status and its headers may differ from the intended page. The notice is also visible with a status filter and when opening a saved report.
- Skip the four HTML checks on HTTP 204 and 205. On HTTP 304, mark document policies, nosniff and CORS for review because the audit lacks the stored response.
- Warn when the first request used HTTP even if a later redirect reached verified HTTPS. The transport finding and its next step appear in the desktop app, CLI and reports.
- Stop before repeating a GET in an anonymous redirect chain and explain the repeated address separately from the five-redirect limit. Redirect destinations must resolve to HTTP or HTTPS without credentials.
- Filter live and saved findings by status in the desktop app and CLI text output. The filtered list shows how many checks match and how many warnings the full report contains. Exports and CLI exit codes use the complete report.
- Explain CSP script declarations in GUI, CLI and reports, including empty policies, directive fallbacks, unsafe keywords, multiple policies and unassessed input. Share bounded CSP parsing with frame protection without changing its results. Present policies still require review, and raw policy values remain excluded.
- Explain observed CORS origin and credentials declarations, including wildcard, null, explicit origins and ambiguous fields, with targeted next steps in GUI, CLI and reports. No Origin probes or browser access tests are performed.
- Open saved schema 3 JSON reports in the desktop app or with CLI `--report PATH`, without HTTP requests or token input. Validate files within the JSON size limit, mark results as saved and read only, and preserve the previous desktop result when opening fails or is cancelled. Loaded reports cannot be exported.
- Add a manual next step to every finding in the desktop app, CLI and Markdown reports. Explain how to resolve missing evidence before giving configuration advice. Guidance uses the shared English/Polish resources and does not perform automatic repairs or additional requests.
- Report missing, repeated or unsupported Content-Type declarations as unassessed review findings for HTML checks, instead of treating missing evidence as not applicable. Preserve checks for declared HTML and skip HTML-only checks for other supported media types.
- Interpret Referrer-Policy fallback lists and explain all eight standard policies. Warn about policies that permit cross-origin path/query disclosure, and distinguish repeated, unrecognized or unsupported fields from an absent header.
- Inspect enforcing CSP frame-ancestors before X-Frame-Options, including multiple policies, duplicate directives and bounded parsing. Unrelated CSP no longer hides missing frame protection, and X-Frame-Options no longer produces a positive result when an overriding CSP source list needs review.
- Add explicit Bearer authentication in the desktop form and CLI `--bearer-stdin`, with HTTPS required, no redirects and bounded token input.
- Record the request authentication mode in JSON reports. Explain HTTP 401/403 without treating a successful status as proof of authentication.
- Keep tokens out of reports and settings, clear the desktop token field at submission, and test the credential boundary against local HTTPS fixtures.
- Export the last desktop audit to JSON or Markdown through a system file dialog, with English/Polish report text and no repeat request.
- Add CLI Markdown output, file exports and a no-request `--dry-run` preview. Preserve existing files and keep partial writes out of the destination filename.
- Add a working desktop preview built with Tauri, React and TypeScript, with a dark interface and English/Polish text resources.
- Add a Rust CLI and shared HTTP auditing engine for eight response header checks, including the existing bounded HSTS parser.
- Show findings as passed, attention needed, review, information or not applicable. Policy presence is not reported as proof of a safe configuration.
- Follow bounded same-origin redirects and the same-host default HTTP-to-HTTPS upgrade. Stop before other redirect destinations.
- Add value-free JSON reports, local HTTP integration tests, a loopback development fixture and build/test CI for Windows, Linux and macOS.

This preview does not execute JavaScript, crawl pages, perform browser login, acquire or refresh tokens, inspect response bodies or replace a complete security assessment.
