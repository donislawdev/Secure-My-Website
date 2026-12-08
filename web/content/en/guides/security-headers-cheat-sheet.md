---
title: "Security headers cheat sheet: values to start from"
linkTitle: Security headers cheat sheet
seoTitle: "Security headers cheat sheet with nginx and Apache examples"
description: "Recommended values for HSTS, Content-Security-Policy, nosniff, Referrer-Policy, frame protection, cookies and more, with nginx and Apache examples."
lead: "One value to start from for every security header, the same advice Secure My Website gives. Adjust each one to your site, and try a Content-Security-Policy in Report-Only mode first."
sources:
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
  - "[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)"
  - "[MDN: HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers)"
---

## The values

| Header | Start with | More |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000` | [HSTS](/checks/strict-transport-security) |
| `Content-Security-Policy` | `script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` | [CSP](/checks/content-security-policy) |
| `X-Content-Type-Options` | `nosniff` | [nosniff](/checks/x-content-type-options) |
| `X-Frame-Options` | `DENY` | [Frame protection](/checks/frame-protection) |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | [Referrer-Policy](/checks/referrer-policy) |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | [Permissions-Policy](/checks/permissions-policy) |
| `Cross-Origin-Opener-Policy` | `same-origin` | [Cross-origin isolation](/checks/cross-origin-isolation) |
| `Set-Cookie` | `Secure; HttpOnly; SameSite=Lax` on every session cookie | [Cookies](/checks/cookies) |
| `Cache-Control` | `no-store` on responses with personal data | [Response caching](/checks/response-caching) |

And the headers to leave out:

| Header | Why | More |
|---|---|---|
| `X-XSS-Protection` | Browsers dropped the filter. Send `0` or nothing. | [Outdated headers](/checks/outdated-headers) |
| `Expect-CT`, `Public-Key-Pins`, `Feature-Policy` | Browsers no longer use them. | [Outdated headers](/checks/outdated-headers) |
| `Server` and `X-Powered-By` with a version | They help attackers look up known flaws. | [Software disclosure](/checks/software-disclosure) |
| `Access-Control-Allow-Origin: null` | Many unrelated pages share that value. | [CORS](/checks/cors) |

## Before you copy them

- **HSTS** is remembered by browsers for the whole `max-age`. Start with a short time if you are not sure every page works over HTTPS, and add `includeSubDomains` only when every subdomain does.
- **Content-Security-Policy** can block scripts your page needs. Send it as `Content-Security-Policy-Report-Only` first and switch once nothing the page needs is reported. A page with inline scripts needs nonces or hashes.
- **frame-ancestors 'none'** and **DENY** stop every site from framing the page, your own included. Use `'self'` and `SAMEORIGIN` if your own pages frame it.
- **Permissions-Policy** turns features off. Leave on the ones the page uses.
- **Cross-Origin-Opener-Policy: same-origin** cuts the link to sign-in or payment windows of other sites. Use `same-origin-allow-popups` if the page opens them.

## nginx

```
add_header Strict-Transport-Security "max-age=31536000" always;
add_header Content-Security-Policy "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
server_tokens off;
```

`always` adds the headers to error responses too. An `add_header` inside a `location` block replaces every `add_header` from the levels above it, so repeat the whole set there or keep it in one included file.

## Apache

```
Header always set Strict-Transport-Security "max-age=31536000"
Header always set Content-Security-Policy "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
ServerTokens Prod
```

These need `mod_headers`. Send `Strict-Transport-Security` only from the HTTPS virtual host.

## Then check

Check the site after the change, with your browser's developer tools or with [Secure My Website](/docs/getting-started), which says for each header whether browsers will follow it and what is still missing.
