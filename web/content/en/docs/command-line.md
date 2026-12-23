---
title: The command line
seoTitle: "Security headers check from the command line"
description: "Check security headers from the terminal with secure-my-website: options, report formats, exit codes 0 to 3, and the full --help text."
lead: "`secure-my-website` gives the same answer as the window, in the terminal or as a report file. It speaks English, and its exit code tells a script what it found."
---

## Common commands

```
# One page, the answer in the terminal
secure-my-website https://example.com/

# One problem as a text to paste into a ticket
secure-my-website https://example.com/ --bug-report framing

# A report to attach to a ticket: one HTML page with no script in it
secure-my-website https://example.com/ --html --output report.html

# Several pages in one scan, from the arguments or from a list with one address per line
secure-my-website https://example.com/ https://example.com/login
secure-my-website --url-list pages.txt

# Find the pages of a site by its links and sitemaps, and check a sample of up to 20
secure-my-website --find-pages https://example.com/

# A saved report again, offline, or two saved reports side by side
secure-my-website --report report.json
secure-my-website --report before.json --compare after.json

# Only the checks of one status, such as the ones to fix
secure-my-website https://example.com/ --status warning
```

`--dry-run` checks the addresses, a project or a baseline and shows the plan without sending a request, reading a token or creating a file.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No warning. With `--baseline`, no new warning. With `--compare`, the comparison finished, with or without differences. |
| `1` | At least one warning. With `--baseline`, at least one new warning. |
| `2` | The input is wrong, or a request, a file or the output failed. |
| `3` | A scan of several addresses is incomplete: at least one address has no result, and the report says why. |

Worth a look and information never change `0`, and neither does a warning that the [project accepts](/docs/projects#accept-a-warning). `0` is not a certificate of security. It means the checks of this program found no warning. A `401` or `403` answer is still a report, not an error.

## Where the output goes

Reports go to the terminal unless you name a file with `--output`. Errors, the progress of a long scan and the line confirming a saved file go to stderr, so the report on stdout stays clean for a pipe. A file that already exists is never replaced, and the folder you name must exist.

`secure-my-website --version` prints the version of the program and of the two file formats it writes, the JSON report and the project file. Keep it in CI logs, so a result can be traced to the program that made it.

## Every option

This is what `secure-my-website --help` prints, word for word:

{{< cli-help >}}
