---
title: "Response caching: Cache-Control for private data"
linkTitle: Response caching
seoTitle: "Cache-Control check for private responses and cookies"
description: "Check whether a CDN or a browser may keep a private response or a response that sets a cookie, and when to send Cache-Control: no-store or private."
check: cache
headers: ["Cache-Control"]
lead: "A shared cache, such as a CDN, can give one user's response to the next. That is fine for a public page and a leak for a signed-in one."
sources:
  - "[RFC 9111: HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)"
  - "[MDN: Cache-Control](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control)"
  - "[OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)"
---

## What it protects

`Cache-Control` and the headers around it decide who may keep a copy of a response: nobody, only the visitor's browser, or a shared cache between the site and its visitors. When a shared cache keeps a response meant for one user, it can hand it, or the cookie it sets, to somebody else.

## When the program judges it

Only when something shows that the response belongs to one user:

- the request used a [Bearer token](/docs/bearer-token), or
- the response sets a cookie the browser keeps.

Otherwise the result is {{< program "status.notApplicable" >}}, and the technical details still show what caches may do with the response.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | The request used a token, and shared caches may keep the response and give it to other users without asking the server. |
| {{< status "review" >}} | The request used a token. Shared caches may keep a copy, but use it only for the same token or after the server agrees. |
| {{< status "review" >}} | The request used a token, and the response does not say `no-store`, so it may stay on the visitor's disk after they sign out. |
| {{< status "review" >}} | The response sets a cookie, and shared caches may keep it with the cookie and give both to other users, or send the cookie on once the server confirms the copy. |
| {{< status "review" >}} | The server answered `304 Not Modified`, which a cache combines with a copy it already has, so the response cannot be judged on its own. |
| {{< status "pass" >}} | The request used a token and the response says `no-store`, or caches do not keep this kind of response. |
| {{< status "pass" >}} | The response sets a cookie, and shared caches may not keep it. |
| {{< status "notApplicable" >}} | No token was sent and no cookie is set, or the server refused the token (`401` or `403`). |

This check never warns about a cookie on its own: the cookie may be harmless, or added to every response by a CDN.

## What to send

For a response with personal data:

```
Cache-Control: no-store
```

Neither the browser nor a shared cache keeps it. When only the visitor's own browser may keep it, use `private`. Remove `public`, `s-maxage` and `must-revalidate` from responses with personal data, because they invite shared caches to keep them.

For a response that sets a cookie belonging to one user, add `private` or `no-store`. `Cache-Control: private="Set-Cookie"` also keeps the cookie out of shared caches.
