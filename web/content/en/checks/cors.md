---
title: Cross-origin access (CORS)
linkTitle: CORS
seoTitle: "CORS check: Access-Control-Allow-Origin explained"
description: "Check which other sites may read a response in a browser: Access-Control-Allow-Origin, a copied Origin, null and credentials explained."
check: cors
headers: ["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"]
lead: "By default, a page of one site cannot read a response of another. CORS headers relax that rule for the sites you name. Relaxed too far, they let any site read a signed-in visitor's data."
sources:
  - "[WHATWG Fetch: CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol)"
  - "[MDN: Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)"
  - "[MDN: Preflight request](https://developer.mozilla.org/en-US/docs/Glossary/Preflight_request)"
  - "[PortSwigger: CORS vulnerabilities](https://portswigger.net/web-security/cors)"
---

## What it protects

A visitor signed in to your site has cookies for it. If your API answers `Access-Control-Allow-Origin` with a site an attacker controls, and allows credentials, a page on that site can call your API with the visitor's cookies and read the answer: their profile, their orders, their tokens.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | `Access-Control-Allow-Origin: null` together with `Access-Control-Allow-Credentials: true`. Any site can open a sandboxed frame with the `null` origin and read the response with the visitor's cookies. |
| {{< status "warning" >}} | The site copies any `Origin` back, or lets in a look-alike name such as `https://example.com.other.test`, and allows credentials. Any site, or anyone who creates such a name, can read the response with the visitor's cookies. |
| {{< status "warning" >}} | The site lets any other site send it data a form cannot send, such as JSON, together with the visitor's cookies. Such a site can then make changes as the signed-in visitor. |
| {{< status "review" >}} | The site copies any `Origin` back, or lets in a look-alike name, without credentials. |
| {{< status "review" >}} | The site lets any other site send it such data, without cookies. Fine for a public API. |
| {{< status "review" >}} | `http://` of the same host may read the response with credentials. Someone who can change unencrypted traffic can use that. |
| {{< status "review" >}} | `*`: any site may read the response, without cookies. Fine for public data, not for private data. |
| {{< status "review" >}} | `*` together with credentials. Browsers refuse that combination, so the setting is most likely a mistake. |
| {{< status "review" >}} | `null` without credentials. Many unrelated pages share that value. |
| {{< status "review" >}} | One named site, with credentials. Make sure you trust that site. |
| {{< status "review" >}} | A CORS header is repeated or cannot be read, `Access-Control-Allow-Origin` holds a list, or `Access-Control-Allow-Credentials` is not exactly `true`. |
| {{< status "info" >}} | There is no `Access-Control-Allow-Origin`, so no other site can read the response. The safe default for most pages. |
| {{< status "info" >}} | One named site may read the response, without cookies. |
| {{< status "info" >}} | `http://` of the same host may read the response, without cookies. |

The technical details also list `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Expose-Headers` and `Access-Control-Max-Age` when the response sends them.

## How it asks

For an https:// address, the program sends up to four more requests to the address the check ended on, each with a different `Origin` header:

| Origin | What it finds |
|---|---|
| `https://secure-my-website.invalid` | a server that copies any `Origin` back. The name cannot exist, so no real site is let in. |
| `null` | a server that trusts sandboxed frames and local files. |
| `https://<your host>.secure-my-website.invalid` | a check that compares only how the name begins. |
| `http://<your host>` | a server that trusts its own unencrypted address. |

They carry no token or cookies and follow no redirects. When the first one may read the response, or the site answers 429 (too many requests), the others are not sent.

Then it sends one `OPTIONS` request as `https://secure-my-website.invalid`. That is the question a browser asks first, called a preflight, when a page of another site wants to send something a form cannot, such as JSON or a `DELETE` request. It asks only and changes nothing on the site. The technical details show each answer with its HTTP status, and which of `POST` with JSON, `PUT`, `PATCH` and `DELETE` the site would let in.

## The limit you should know

The program asks the address you entered, as one other site, and runs no script of it. Another address of your API can answer differently, and a server can check names in a way these requests do not reach, such as a name that only ends with your domain. Try a change in a browser before you rely on it.

## What to send

Let other sites read a response only if they must, and name each one:

```
Access-Control-Allow-Origin: https://app.example.com
Vary: Origin
```

Add `Access-Control-Allow-Credentials: true` only when that site must read the response with the visitor's cookies. Never copy the request's `Origin` back without checking it against a list, never allow `null`, and keep `*` for public data such as fonts or open APIs.
