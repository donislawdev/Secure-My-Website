# Changelog

## Unreleased

- Export the last desktop audit to JSON or Markdown through a system file dialog, with English/Polish report text and no repeat request.
- Add CLI Markdown output, file exports and a no-request `--dry-run` preview. Preserve existing files and keep partial writes out of the destination filename.
- Add a working desktop preview built with Tauri, React and TypeScript, with a dark interface and English/Polish text resources.
- Add a Rust CLI and shared HTTP auditing engine for eight response header checks, including the existing bounded HSTS parser.
- Show findings as passed, attention needed, review, information or not applicable. Policy presence is not reported as proof of a safe configuration.
- Follow bounded same-origin redirects and the same-host default HTTP-to-HTTPS upgrade. Stop before other redirect destinations.
- Add value-free JSON reports, local HTTP integration tests, a loopback development fixture and build/test CI for Windows, Linux and macOS.

This preview does not execute JavaScript, crawl pages, authenticate, inspect response bodies or replace a complete security assessment.
