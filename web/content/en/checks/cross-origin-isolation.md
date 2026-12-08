---
title: "Cross-origin isolation: COOP, COEP and CORP"
linkTitle: Cross-origin isolation
seoTitle: "COOP, COEP and CORP check: cross-origin isolation"
description: "Check Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy and Cross-Origin-Resource-Policy: what each one isolates, and when a page needs them."
check: isolation
headers: ["Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy"]
lead: "Three headers keep pages of other sites away from yours: from its window, from its process in the browser, and from its files. Whether a page needs them depends on what it does."
sources:
  - "[MDN: Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy)"
  - "[MDN: Cross-Origin-Embedder-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)"
  - "[MDN: Cross-Origin-Resource-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy)"
  - "[web.dev: Making your website cross-origin isolated](https://web.dev/articles/coop-coep)"
---

## What they protect

- **Cross-Origin-Opener-Policy (COOP)** cuts the link between your page and a page of another site that opened it, or that it opened. Without it, the other page can reach your window, for example to send it to another address.
- **Cross-Origin-Embedder-Policy (COEP)** makes your page load files from other sites only when they agree to it. With `COOP: same-origin`, it isolates the page completely and unlocks features such as `SharedArrayBuffer`.
- **Cross-Origin-Resource-Policy (CORP)** decides which sites may embed this response, as an image, a script or another file. It protects private files of a signed-in user from being loaded by another site.

## What the program says

| Result | When |
|---|---|
| {{< status "pass" >}} | The page is isolated: `Cross-Origin-Opener-Policy: same-origin` with `Cross-Origin-Embedder-Policy`. |
| {{< status "pass" >}} | COOP stops pages of other sites from reaching this window. |
| {{< status "pass" >}} | CORP lets only your own site load this response. |
| {{< status "review" >}} | Browsers ignore at least one of these headers, because its value is wrong, it is sent twice or the page does not use HTTPS. |
| {{< status "review" >}} | The response does not say clearly what kind of file it is, so the program cannot tell which policies apply. |
| {{< status "info" >}} | There is no COOP. Many sites work this way on purpose. |
| {{< status "info" >}} | Any site may embed this response. That is normal for public files. |
| {{< status "notApplicable" >}} | The response has no content because of its HTTP status. |

This check never says {{< program "status.warning" >}}: only the team of a site knows whether a page needs isolation. The technical details show each header and its Report-Only variant, and whether the page is in a secure context.

## What to send

A page that handles accounts or payments benefits from COOP:

```
Cross-Origin-Opener-Policy: same-origin
```

If it opens sign-in or payment windows of other sites that must talk back to it, use `same-origin-allow-popups` instead. After the change, check that sign-in, payment and other windows still work.

A response with private data, such as a file or an image of a signed-in user, can keep other sites from embedding it:

```
Cross-Origin-Resource-Policy: same-origin
```

Use `same-site` when your own subdomains load it, and `cross-origin` for files that pages of other sites must load, such as files on a shared CDN.

Full isolation with COEP is worth it only when a page needs the features it unlocks. Every file the page loads from another site must then allow it, so try it first as `Cross-Origin-Embedder-Policy-Report-Only`.
