# Changelog

## Unreleased

- Report missing, repeated or unsupported Content-Type declarations as unassessed review findings for HTML checks, instead of treating missing evidence as not applicable. Preserve checks for declared HTML and skip HTML-only checks for other supported media types.
- Interpret Referrer-Policy fallback lists and explain all eight standard policies. Warn about policies that permit cross-origin path/query disclosure, and distinguish repeated, unrecognized or unsupported fields from an absent header.
- Inspect enforcing CSP frame-ancestors before X-Frame-Options, including multiple policies, duplicate directives and bounded parsing. Unrelated CSP no longer hides missing frame protection, and X-Frame-Options no longer produces a positive result when an overriding CSP source list needs review.
- Add explicit Bearer authentication in the desktop form and CLI `--bearer-stdin`, with HTTPS required, no redirects and bounded token input.
- Use JSON schema version 2 with the request authentication mode. Explain HTTP 401/403 without treating a successful status as proof of authentication.
- Keep tokens out of reports and settings, clear the desktop token field at submission, and test the credential boundary against local HTTPS fixtures.
- Export the last desktop audit to JSON or Markdown through a system file dialog, with English/Polish report text and no repeat request.
- Add CLI Markdown output, file exports and a no-request `--dry-run` preview. Preserve existing files and keep partial writes out of the destination filename.
- Add a working desktop preview built with Tauri, React and TypeScript, with a dark interface and English/Polish text resources.
- Add a Rust CLI and shared HTTP auditing engine for eight response header checks, including the existing bounded HSTS parser.
- Show findings as passed, attention needed, review, information or not applicable. Policy presence is not reported as proof of a safe configuration.
- Follow bounded same-origin redirects and the same-host default HTTP-to-HTTPS upgrade. Stop before other redirect destinations.
- Add value-free JSON reports, local HTTP integration tests, a loopback development fixture and build/test CI for Windows, Linux and macOS.

This preview does not execute JavaScript, crawl pages, perform browser login, acquire or refresh tokens, inspect response bodies or replace a complete security assessment.
