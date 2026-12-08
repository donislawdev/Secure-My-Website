---
title: Read the result
seoTitle: "Read a security headers result: To fix, Worth a look"
description: "What the answer at the top of a result means, how checks are grouped into To fix, Worth a look and In order, and what each status sign says."
lead: "Every result says the same things in the same order: one sentence, the problems to fix first, then each check in its group."
---

## The answer at the top

A result opens with one sentence that says whether the page is in order. When the page has problems, up to three of them follow under **{{< program "summary.startWith" >}}**, the most serious first. Each one names the header and the advice of its check.

There is no overall score or grade, on purpose. A page without a Content-Security-Policy and a page without a Referrer-Policy are not one point apart. The weight of each problem follows the scoring of the [Mozilla HTTP Observatory](https://developer.mozilla.org/en-US/observatory), so the problems that matter most come first.

## The groups

| Group | What it means |
|---|---|
| {{< status "warning" >}} | A protection is missing or weak, and the check says what to send instead. |
| {{< status "review" >}} | A setting that is fine for some sites and not for others, such as an HSTS time under six months, or a CORS policy that lets every site read the response. |
| {{< status "pass" >}} | The header is set the way the guidance recommends. |
| {{< status "info" >}} | Something worth knowing that needs nothing, such as no Permissions-Policy, which is optional. |
| {{< status "notApplicable" >}} | The check does not apply to this response, such as a page check on a JSON response. |

**{{< program "status.info" >}}** and **{{< program "status.notApplicable" >}}** wait folded under **{{< program "checks.folded" >}}**. In a terminal that shows colour, each status has its colour as well as its sign. Output that goes to a file or a pipe has no colour codes, and neither does any output when `NO_COLOR` is set.

## A check that cannot judge

When the program cannot tell, it says so instead of guessing. A header sent twice with different values, a policy too long to read, or a redirect the audit stopped at gives a result that says why the check could not be judged. [The list of checks](/checks#shared) shows these answers in full.

## Open a check

Select a check, or **{{< program "checks.expandAll" >}}**, to see three parts:

- **{{< program "finding.meaning" >}}** - what the result means for your visitors and what could go wrong.
- **{{< program "finding.nextStep" >}}** - the header and a value to start from, only when there is something to do.
- **{{< program "finding.technical" >}}** - what the check saw: the directives, the values it read, the certificate and the redirects.

## What a result does not say

A page in order has the checked headers set the way the guidance recommends. That says nothing about the code, the server or the data behind them: Secure My Website is not a vulnerability scanner. [Honest limits](/docs/limits) lists what it does not see.
