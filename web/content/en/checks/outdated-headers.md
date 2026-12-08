---
title: "Outdated headers: X-XSS-Protection, Expect-CT and more"
linkTitle: Outdated headers
seoTitle: "X-XSS-Protection, Expect-CT, HPKP: outdated security headers"
description: "Check for security headers browsers no longer use: X-XSS-Protection, Expect-CT, Public-Key-Pins and Feature-Policy, and what to send instead."
check: legacy
headers: ["X-XSS-Protection", "Expect-CT", "Public-Key-Pins", "Feature-Policy"]
lead: "Some security headers were dropped by browsers years ago. They protect nothing today, and one of them could even be turned against the page in older browsers."
sources:
  - "[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)"
  - "[MDN: X-XSS-Protection](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-XSS-Protection)"
  - "[MDN: Expect-CT](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Expect-CT)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## The headers

- **X-XSS-Protection** turned on a filter in old browsers that tried to spot injected scripts. Current browsers removed it, and the filter itself could be abused to hide parts of a page or leak data.
- **Expect-CT** asked browsers to check Certificate Transparency. Browsers now do that for every certificate.
- **Public-Key-Pins** and **Public-Key-Pins-Report-Only** pinned the site's keys. A mistake could lock visitors out for months, and browsers dropped it.
- **Feature-Policy** was renamed to [Permissions-Policy](/checks/permissions-policy), with a new syntax.

## What the program says

| Result | When |
|---|---|
| {{< status "review" >}} | `X-XSS-Protection` turns the old filter on, such as `1; mode=block`, or cannot be read. |
| {{< status "info" >}} | The response sends other headers browsers no longer use. They do no harm, and they protect nothing. The technical details name them. |
| {{< status "pass" >}} | No outdated security header, or only `X-XSS-Protection: 0`, which turns the filter off as recommended. |

This check never says {{< program "status.warning" >}}. The values of these headers are not saved in reports.

## What to do

Set `X-XSS-Protection` to `0` or remove it, and protect the page with a [Content-Security-Policy](/checks/content-security-policy) instead. Remove `Expect-CT` and `Public-Key-Pins`. If the response sends `Feature-Policy`, move its rules to `Permissions-Policy` first, then remove it.

These headers are often added by an old configuration template or a security plugin. Look for them in the server, the proxy and the application, because any of them can add a header.
