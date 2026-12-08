---
title: "Frame protection: X-Frame-Options and frame-ancestors"
linkTitle: Frame protection
seoTitle: "Clickjacking check: X-Frame-Options and frame-ancestors"
description: "Check whether other sites can show your page in a frame: X-Frame-Options DENY or SAMEORIGIN, CSP frame-ancestors, and protection from clickjacking."
check: framing
headers: ["X-Frame-Options", "frame-ancestors"]
lead: "If any site can show your page inside a frame, it can hide it under a fake page and trick visitors into clicking your buttons. This is called clickjacking."
sources:
  - "[MDN: X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options)"
  - "[MDN: CSP frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors)"
  - "[OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)"
---

## What it protects

A page that can be framed by any site can be laid, invisible, over a page the attacker controls. The visitor thinks they click a harmless button and clicks yours instead: a payment, a setting, a delete. Two headers stop it. The newer one is `frame-ancestors` in the Content-Security-Policy, and the older one is `X-Frame-Options`.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | Nothing stops other sites from framing the page. |
| {{< status "warning" >}} | `frame-ancestors` allows any site: `*`, `http:` or `https:`. Browsers then ignore `X-Frame-Options`. |
| {{< status "review" >}} | The Content-Security-Policy cannot be read, or is too long to read, so the program cannot tell, even when `X-Frame-Options` is there. |
| {{< status "pass" >}} | `X-Frame-Options` is `DENY` or `SAMEORIGIN`. |
| {{< status "pass" >}} | `frame-ancestors 'none'`, `'self'`, or a list of named sites. Check that you trust every site on the list. |
| {{< status "notApplicable" >}} | The response is not a page, such as JSON or an image. |

When a policy has `frame-ancestors`, browsers follow it and ignore `X-Frame-Options`, so the program judges `frame-ancestors` first.

## What to send

If no site should frame the page:

```
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```

If only your own site should:

```
Content-Security-Policy: frame-ancestors 'self'
X-Frame-Options: SAMEORIGIN
```

Add `frame-ancestors` to the policy you already send rather than a second `Content-Security-Policy` header. Keep `X-Frame-Options` with the same meaning for older browsers. `ALLOW-FROM` is not supported by current browsers: to allow named sites, list them in `frame-ancestors`.

`frame-ancestors` works only in a header. In a `<meta>` tag, browsers ignore it.
