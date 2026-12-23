---
title: "Cookies: Secure, HttpOnly and SameSite"
linkTitle: Cookies
seoTitle: "Cookie security check: Secure, HttpOnly, SameSite"
description: "Check every cookie a page sets: Secure, HttpOnly, SameSite, Domain, lifetime and __Host- prefixes, and which cookies browsers reject."
check: cookies
headers: ["Set-Cookie"]
lead: "A session cookie is the key to a signed-in account. Its attributes decide whether it can travel unencrypted, be read by a script or be sent along with requests from other sites."
sources:
  - "[RFC 6265: HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265)"
  - "[MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)"
  - "[OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)"
---

## What the attributes do

- **Secure** sends the cookie only over HTTPS, so nobody on the network can read it.
- **HttpOnly** hides it from scripts, so an injected script cannot steal it.
- **SameSite** leaves it out of most requests that other sites start, which blocks many cross-site request forgery attacks. `Lax` and `Strict` do that, `None` sends it everywhere and needs `Secure`.
- **Domain** shares it with every subdomain. Without it, the cookie stays on the host that set it.
- A **`__Host-`** prefix makes browsers insist on `Secure`, `Path=/` and no `Domain`. In Chrome and Firefox, **`__Host-Http-`** insists on `HttpOnly` as well.

## What the program says

The check reads every cookie the responses set, including those on the redirects to the page. Cookie values are never saved, only names, domains and attributes.

| Result | When |
|---|---|
| {{< status "warning" >}} | Browsers reject at least one cookie because of a wrong attribute, such as `SameSite=None` without `Secure`, so the site does not get the cookie it set. |
| {{< status "warning" >}} | At least one cookie has no `Secure`, so it can travel over plain HTTP. |
| {{< status "warning" >}} | Scripts can read a cookie that keeps people signed in, because it has no `HttpOnly`. The program knows such cookies by the names common frameworks give them, such as `PHPSESSID`, `JSESSIONID` or `connect.sid`. |
| {{< status "review" >}} | Some cookies can be read by scripts (no `HttpOnly`), are sent with requests from other sites (no `SameSite`) or are shared with subdomains (`Domain`). Whether that matters depends on what each cookie does. |
| {{< status "pass" >}} | Every cookie is `Secure`, `HttpOnly`, has `SameSite` and stays on its host. |
| {{< status "info" >}} | The responses only delete cookies and set no new ones. |
| {{< status "notApplicable" >}} | The page sets no cookies. |

The technical details list each cookie with its attributes, its lifetime, and the reason a browser rejects it.

## What to send

A session cookie:

```
Set-Cookie: __Host-session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

Keep `Secure`, `HttpOnly` and `SameSite` on new cookies. Leave out `HttpOnly` only for a cookie a script really needs, and `Domain` only when subdomains must share it. Use `SameSite=None` only when another site must send the cookie, and always with `Secure`.

## The cookies it cannot see

The program sends no cookies and runs no JavaScript, so it sees only the cookies of the responses it gets. A session cookie is often set by the page you reach after signing in, and a cookie a script sets never appears in a header. Check the login page and the pages behind it too.
