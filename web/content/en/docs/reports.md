---
title: Reports
seoTitle: "Security headers report in HTML, Markdown or JSON"
description: "Save a security headers report as HTML, Markdown or JSON, open it again offline, compare two reports and see every new warning."
lead: "A report keeps a result to share, attach to a ticket or compare later. Saving one sends no new request."
---

## Save a report

After a scan, **{{< program "export.title" >}}** in the header of the result saves it as HTML, Markdown or JSON. In the command line, add `--html`, `--markdown` or `--json` with `--output FILE`, or leave out `--output` to print it.

- **HTML** is one file to open in any browser, print or attach to a ticket. It follows the light or dark setting of the reader and prints light. It runs no script and loads nothing when opened, and its own Content-Security-Policy blocks every request.
- **Markdown** suits issues, pull requests and wikis. Values from the response are set as code, so they never turn into links.
- **JSON** is for automation and for opening the report again later.

Reports saved from the window use the language of the window. The command line writes English. A file that already exists is never replaced. The report is written to a temporary file in the same folder first and gets its name only when it is complete.

## What a report names

A report keeps each address with its path, the address the response came from, the names on the certificate, the hosts a Content-Security-Policy or CORS allows, cookie names and domains, and software names from headers. Together they can name internal hosts. It leaves out the part of an address after `?` or `#`, cookie values and the values of other headers. Look through a report before you share it.

## Report one problem

To hand one problem to somebody who can fix it, open its row in the result and choose **{{< program "bugReport.copy" >}}**. It copies a text to paste into an issue tracker that shows Markdown. In the command line, name the check, also with a saved report:

```
secure-my-website https://example.com/ --bug-report framing
```

The text says where the problem is, what it means, what to do, what the check saw, how to see it without this program, for example with `curl`, and how to check the fix. When several addresses have the same problem, it is one bug report that lists them all. Read it before you share it: it names the address, without the part after `?` like every report, and shows what the site sent. A token is never in it. `--help` lists the names of the checks.

## Open a saved report

**{{< program "import.title" >}}** in the window, or `--report FILE`, shows a saved JSON report without sending anything. It is marked as a saved file: the program shows what was recorded, does not judge it again, and cannot tell whether somebody edited the file.

## Compare two reports

**{{< program "compare.action" >}}**, or `--compare SECOND`, shows what changed, check by check, and marks every **{{< program "compare.newWarning" >}}**. Two reports of one address each are compared directly, even when their addresses differ, so staging can be compared with production. Reports of several addresses are compared address by address.

```
secure-my-website --report before.json --compare after.json
```

## Compare with a baseline

A baseline is a report you saved earlier, for example from the last release. `--baseline FILE` compares a new scan with it and ends with `1` only when a warning is new. A warning is new when the baseline has no warning for that check with the same explanation. In the window, **{{< program "compare.savedAction" >}}** does the same after a scan. [Run it in CI](/docs/ci) shows the whole setup.

## The JSON report

A JSON report has `schemaVersion` 3. It describes a scan: `authentication`, and `entries` with one entry for each address in order. An entry has `address` and either `report`, with the findings and the settings the checks read, or `failure`, with the reason the address has no result. A finding has an `id`, a `status` and a `detailKey` such as `detail.hstsMissing`, the key of its explanation.

Ignore fields you do not know. The format is not frozen yet: a later release may still change it, and its notes will say how.
