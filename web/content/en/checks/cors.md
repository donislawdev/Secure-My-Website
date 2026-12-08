---
title: Cross-origin access (CORS)
linkTitle: CORS
seoTitle: "CORS check: Access-Control-Allow-Origin explained"
description: "Check which other sites may read a response in a browser: Access-Control-Allow-Origin, *, null and Access-Control-Allow-Credentials explained."
check: cors
headers: ["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"]
lead: "By default, a page of one site cannot read a response of another. CORS headers relax that rule for the sites you name. Relaxed too far, they let any site read a signed-in visitor's data."
sources:
  - "[WHATWG Fetch: CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol)"
  - "[MDN: Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)"
  - "[PortSwigger: CORS vulnerabilities](https://portswigger.net/web-security/cors)"
---

## What it protects

A visitor signed in to your site has cookies for it. If your API answers `Access-Control-Allow-Origin` with a site an attacker controls, and allows credentials, a page on that site can call your API with the visitor's cookies and read the answer: their profile, their orders, their tokens.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | `Access-Control-Allow-Origin: null` together with `Access-Control-Allow-Credentials: true`. Any site can open a sandboxed frame with the `null` origin and read the response with the visitor's cookies. |
| {{< status "review" >}} | `*`: any site may read the response, without cookies. Fine for public data, not for private data. |
| {{< status "review" >}} | `*` together with credentials. Browsers refuse that combination, so the setting is most likely a mistake. |
| {{< status "review" >}} | `null` without credentials. Many unrelated pages share that value. |
| {{< status "review" >}} | One named site, with credentials. Make sure you trust that site. |
| {{< status "review" >}} | A CORS header is repeated or cannot be read, `Access-Control-Allow-Origin` holds a list, or `Access-Control-Allow-Credentials` is not exactly `true`. |
| {{< status "info" >}} | There is no `Access-Control-Allow-Origin`, so no other site can read the response. The safe default for most pages. |
| {{< status "info" >}} | One named site may read the response, without cookies. |

The technical details also list `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Expose-Headers` and `Access-Control-Max-Age` when the response sends them.

## The limit you should know

The program sends an ordinary request, without an `Origin` header and without a preflight. A server that answers CORS only when a request carries `Origin`, or that copies the visitor's `Origin` back, looks like a site without CORS here. To check that case, send a request with `Origin: https://attacker.example` yourself and look at the answer.

## What to send

Let other sites read a response only if they must, and name each one:

```
Access-Control-Allow-Origin: https://app.example.com
Vary: Origin
```

Add `Access-Control-Allow-Credentials: true` only when that site must read the response with the visitor's cookies. Never copy the request's `Origin` back without checking it against a list, never allow `null`, and keep `*` for public data such as fonts or open APIs.
