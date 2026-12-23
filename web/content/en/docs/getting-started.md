---
title: Your first check
seoTitle: "Check the security headers of a page in two minutes"
description: "Check the security headers of one page in the window or the command line, and read the answer: what to fix first, and what each check found."
lead: "Pick a page of your site, check it, and read what to fix first. It takes about two minutes."
---

## Pick a page

Any address works: a public site, a staging server, a site on `localhost` or one inside your company network. Secure My Website runs on your machine, so it reaches what your machine reaches. An address without `http://` or `https://` gets `https://`.

Check only your own sites, or sites you have permission to check. The program sends the same `GET` request a browser sends when somebody opens the page, and a few more questions to the site and to the DNS. [What it sends](/security) lists every one.

## In the window

1. Start `secure-my-website-desktop`.
2. Type the address and select **{{< program "inspect.start" >}}**.
3. Read the answer at the top: one sentence, and, when the page has problems, up to three of them under **{{< program "summary.startWith" >}}**. Select one to go to its check.
4. Open any check for **{{< program "finding.meaning" >}}**, **{{< program "finding.nextStep" >}}** and **{{< program "finding.technical" >}}**.

## In the command line

```
secure-my-website https://example.com/
```

The answer comes first, then the checks in their groups, then the technical details: the HTTP status, the protocol, the TLS version, the certificate and what each check saw. The command ends with `0` when no check has a warning, and with `1` when one has, so a script or a CI job can act on it.

## What to do with the answer

Start with the problems under **{{< program "summary.startWith" >}}**. Each one names the header and a value to start from, such as `Strict-Transport-Security` with `max-age=31536000`. Change the configuration of your server, your proxy or your CDN, then check the page again.

[Read the result](/docs/read-the-result) explains the groups and the signs, and [the checks](/checks) explain each header in detail.

## Then

- [Check several pages at once](/docs/several-pages), because each page can send different headers.
- [Save a report](/docs/reports) to attach to a ticket.
- [Run it in CI](/docs/ci) so a header that disappears breaks the build.
