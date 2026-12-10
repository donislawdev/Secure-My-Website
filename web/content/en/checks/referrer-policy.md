---
title: Referrer-Policy
linkTitle: Referrer-Policy
seoTitle: "Referrer-Policy check: what other sites see of your URLs"
description: "Check the Referrer-Policy header: how much of a page's address other sites see, why unsafe-url leaks data, and which value to send."
check: referrer
headers: ["Referrer-Policy"]
lead: "When a visitor follows a link or the page loads a file from another site, the browser tells that site where the visitor came from. Referrer-Policy decides how much it tells."
sources:
  - "[W3C: Referrer Policy](https://www.w3.org/TR/referrer-policy/)"
  - "[MDN: Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## What it protects

The address of a page can hold more than a path: a search term, an order number, a reset token or an e-mail address after `?`. Sent to other sites, it ends up in their logs and analytics. A strict Referrer-Policy sends other sites only your domain.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | `unsafe-url`: the full address goes to every other site, even over plain HTTP. |
| {{< status "warning" >}} | `no-referrer-when-downgrade`: the full address goes to every other HTTPS site. |
| {{< status "review" >}} | `origin` or `origin-when-cross-origin`: your domain goes even to sites on plain HTTP. |
| {{< status "review" >}} | The header is sent more than once, has no value browsers recognize, has quotes or capital letters, or lists more than 32 values. |
| {{< status "pass" >}} | `no-referrer`, `same-origin`, `strict-origin` or `strict-origin-when-cross-origin`. |
| {{< status "info" >}} | There is no Referrer-Policy. Browsers then use their own default, which sends other sites only your domain. |
| {{< status "notApplicable" >}} | The response is not a page, such as JSON or an image. |

A comma-separated list is allowed, so a value for older browsers can come first. Browsers use the last value they recognize, and so does the program.

A page can also set its policy with `<meta name="referrer" content="…">`. Browsers then use that for the page instead of the header, and so does the program when it can read the HTML of the page. The technical details show the policy the tag sets.

## What to send

```
Referrer-Policy: strict-origin-when-cross-origin
```

Your own site still gets the full address, which analytics on your own pages need, and other sites see only `https://example.com/`. If other sites need nothing at all, send `no-referrer`.

```
# nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;

# Apache
Header always set Referrer-Policy "strict-origin-when-cross-origin"
```

Either way, keep personal data out of addresses. A policy limits what goes to other sites, not what stays in your own logs and the browser's history.
