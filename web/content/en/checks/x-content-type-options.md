---
title: "X-Content-Type-Options: nosniff"
linkTitle: X-Content-Type-Options
seoTitle: "X-Content-Type-Options nosniff check"
description: "Check X-Content-Type-Options: nosniff, which stops browsers from guessing a file's type and running a file that is not a script as one."
check: nosniff
headers: ["X-Content-Type-Options"]
lead: "`nosniff` tells the browser to trust the type the server declares instead of guessing it from the content. One line, and it closes a whole class of tricks."
sources:
  - "[MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options)"
  - "[WHATWG Fetch: X-Content-Type-Options](https://fetch.spec.whatwg.org/#x-content-type-options-header)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## What it protects

Without `nosniff`, a browser may look at the content of a file and decide it is something else than the server said. A file uploaded as an image or served as text can then run as a script or a style sheet. With `nosniff`, a script or a style sheet with the wrong `Content-Type` is refused.

```
X-Content-Type-Options: nosniff
```

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | There is no valid `X-Content-Type-Options: nosniff`, the header is sent twice, or it has another value. |
| {{< status "review" >}} | `nosniff` is there, but the response's `Content-Type` is missing or unclear, so the program cannot tell how browsers treat it. |
| {{< status "pass" >}} | `nosniff` is there, and the response declares its type. |

This check reads every kind of response, not only pages. The technical details show the `Content-Type` the response declared.

## What to send

Send the header on every response, and send each file with the right `Content-Type`, such as `text/html` for a page, `text/javascript` for a script and `application/json` for JSON.

```
# nginx
add_header X-Content-Type-Options "nosniff" always;

# Apache
Header always set X-Content-Type-Options "nosniff"
```

`nosniff` is the only value the header has. The program counts it only when the response sends one header with exactly that value, so send it once, from one place: the server or the proxy, not both.
