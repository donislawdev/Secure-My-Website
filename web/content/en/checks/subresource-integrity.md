---
title: Integrity of external code (SRI)
linkTitle: Subresource Integrity
seoTitle: "Subresource Integrity check: integrity, crossorigin and Integrity-Policy"
description: "Check whether scripts and stylesheets from other hosts carry an integrity hash with crossorigin, and what Integrity-Policy would block on the page."
check: integrity
headers: ["Integrity-Policy", "Integrity-Policy-Report-Only"]
lead: "A script from a CDN runs with the same power as your own code. An integrity hash makes the browser refuse it if the file ever changes."
sources:
  - "[W3C: Subresource Integrity](https://w3c.github.io/webappsec-subresource-integrity/)"
  - "[MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity)"
  - "[MDN: Integrity-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Integrity-Policy)"
---

## What it protects

If the host of a library is broken into, or the file at the same address changes, every site that loads it runs the new code. With `integrity`, the browser compares the file with a hash you wrote into the page and refuses a file that differs. The `Integrity-Policy` header goes further: it makes browsers that support it refuse every script or stylesheet of the covered kinds that has no checked hash.

## What the program looks at

The scripts and stylesheets in the HTML of the page, with their `integrity` and `crossorigin` attributes, and the `Integrity-Policy` and `Integrity-Policy-Report-Only` headers. The files themselves are not downloaded, so the program cannot tell whether a hash matches.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | `Integrity-Policy` blocks a script or stylesheet of the page, or a file from another host has `integrity` without `crossorigin`, which browsers refuse. |
| {{< status "review" >}} | `Integrity-Policy-Report-Only` would block part of the page, or files from other hosts load without `integrity`. |
| {{< status "info" >}} | Only part of the page could be read. |
| {{< status "pass" >}} | Every script and stylesheet from another host has `integrity`. |
| {{< status "notApplicable" >}} | The page loads no scripts or stylesheets from other hosts, or its HTML could not be read. |

Under `Integrity-Policy`, files from your own site need `integrity` and `crossorigin` too, because the browser checks every request of the covered kinds.

## What to send

```html
<script src="https://cdn.example.net/lib-4.2.0.min.js"
        integrity="sha384-…"
        crossorigin="anonymous"></script>
```

Take the hash from the library's documentation, or compute it with `openssl dgst -sha384 -binary lib.js | openssl base64 -A`. Pin an exact version in the address, because a file whose content changes cannot keep a hash.

To require hashes, try the policy first in report-only mode:

```
Integrity-Policy-Report-Only: blocked-destinations=(script), endpoints=(integrity)
Reporting-Endpoints: integrity="https://example.com/reports"
```
