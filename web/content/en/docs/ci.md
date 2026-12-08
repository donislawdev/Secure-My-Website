---
title: Run it in CI
seoTitle: "Security headers check in CI, failing only on new warnings"
description: "Check security headers in CI with GitHub Actions or any pipeline. Save a baseline once, and fail the job only when a warning is new."
lead: "Save a baseline once, from a state you accept. Every run then compares with it, and the job fails only when a header gets worse."
---

## The idea

A site that already has known problems would fail every build if any warning stopped it. A baseline fixes that: the job fails only when a check has a warning the baseline did not have. Known warnings stay in the report and keep `0`.

## Set it up

Keep the addresses and options in a [project file](/docs/projects), so the window and CI run the same scan:

```
secure-my-website https://staging.example.com/ https://staging.example.com/login --save-project shop.json
```

Save a baseline once, from a state you accept:

```
secure-my-website --project shop.json --json --output baseline.json
```

Commit both files. Then let every run compare with the baseline:

```
secure-my-website --project shop.json --baseline baseline.json
```

## What the job sees

| Exit code | When |
|---|---|
| `0` | No new warning. Warnings the baseline already had are listed and keep `0`. |
| `1` | At least one check has a warning the baseline did not have with the same explanation. |
| `2` | The project, the baseline or an address is wrong, or the output failed. The baseline is read before any request, so a broken file sends nothing. |
| `3` | At least one address could not be checked, so a job never passes on part of the list. |

To keep the new report as well, for example as a build artifact, add `--json --output current.json`.

## GitHub Actions

Build the command line from source in the job, or use a release file once releases are published, and run it against a site the job can reach:

```yaml
name: Security headers
on: [push]
jobs:
  headers:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Build the command line
        run: |
          git clone --depth 1 https://github.com/donislawdev/Secure-My-Website smw
          cd smw && cargo build --locked --release -p secure-my-website-cli
      - name: Check the headers
        run: smw/target/release/secure-my-website --project shop.json --baseline baseline.json
```

Pin the repository to a commit or a release tag, so a change in the program does not change your results without notice. `secure-my-website --version` in the log records which program made the result.

## When a warning is on purpose

Some warnings are deliberate, such as a staging site without HSTS. Instead of saving a new baseline, [accept the warning in the project](/docs/projects#accept-a-warning) with a reason and an optional last day. After that day it counts again.
