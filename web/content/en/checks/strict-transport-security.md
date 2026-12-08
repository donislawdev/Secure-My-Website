---
title: Strict-Transport-Security (HSTS)
linkTitle: HSTS
seoTitle: "HSTS check: Strict-Transport-Security max-age and preload"
description: "Check the Strict-Transport-Security (HSTS) header: whether it is set, its max-age, includeSubDomains and preload, and what max-age=0 does."
check: hsts
headers: ["Strict-Transport-Security"]
lead: "HSTS tells browsers to use only HTTPS for your site, even when somebody types `http://` or follows an old link."
sources:
  - "[RFC 6797: HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797)"
  - "[MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)"
  - "[hstspreload.org](https://hstspreload.org/)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## What it protects

A visitor who types `example.com` or follows an old `http://` link starts with an unencrypted request, even when the site redirects to HTTPS at once. An attacker on the network can take over that first request and never let the visitor reach HTTPS. With HSTS, the browser remembers the site and goes straight to HTTPS for the time `max-age` gives, in seconds.

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | There is no Strict-Transport-Security header. |
| {{< status "warning" >}} | The header has a mistake, such as a missing or wrong `max-age`, so browsers ignore it. |
| {{< status "warning" >}} | `max-age=0`, which tells browsers to forget the protection. |
| {{< status "review" >}} | `max-age` is under six months. That is normal while you try HSTS out. |
| {{< status "review" >}} | The header asks for `preload`, but the preload list needs a `max-age` of at least one year and `includeSubDomains`. |
| {{< status "review" >}} | The header is sent twice or cannot be read, so the program cannot tell which policy browsers follow. |
| {{< status "pass" >}} | HSTS is on for at least six months. |
| {{< status "notApplicable" >}} | The page is on plain HTTP, where browsers ignore HSTS, or the address is an IP number, which HSTS cannot protect. |

The check reads the final HTTPS response. When the address redirects, check the page the redirect lands on too: HSTS on the home page alone leaves other entry points open.

## What to send

Send the header on every HTTPS response:

```
# nginx
add_header Strict-Transport-Security "max-age=31536000" always;

# Apache
Header always set Strict-Transport-Security "max-age=31536000"
```

`31536000` seconds is one year. If you are not sure every page works over HTTPS, start with a shorter time, such as one day (`86400`), and raise it once nothing breaks. A browser that saw a long `max-age` keeps it for that long, even if you remove the header later.

## includeSubDomains and preload

`includeSubDomains` extends the protection to every subdomain. Add it only when every subdomain works over HTTPS, including internal ones such as `intranet.example.com`.

`preload` asks to be built into browsers, so even the very first visit uses HTTPS. The header alone does not do it: you also submit the domain at [hstspreload.org](https://hstspreload.org/), which requires `max-age` of at least `31536000`, `includeSubDomains` and `preload`. Leaving the list takes months, so treat it as a commitment.

## Turning HSTS off

`max-age=0` tells browsers to forget HSTS for the site. Use it only when you mean to stop serving HTTPS, and remember that browsers learn it only when they reach the site over HTTPS again.
