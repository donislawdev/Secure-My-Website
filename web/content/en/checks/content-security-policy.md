---
title: Content-Security-Policy (CSP)
linkTitle: Content-Security-Policy
seoTitle: "CSP check: does your Content-Security-Policy stop scripts?"
description: "Check whether a Content-Security-Policy stops an injected script: script-src, default-src, unsafe-inline, unsafe-eval, nonces, hashes and Report-Only."
check: csp
headers: ["Content-Security-Policy"]
lead: "A Content-Security-Policy tells the browser which scripts a page may run. A good one stops a script an attacker manages to inject. A loose one only looks like protection."
sources:
  - "[W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)"
  - "[MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy)"
  - "[OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)"
  - "[web.dev: Mitigate cross-site scripting with a strict CSP](https://web.dev/articles/strict-csp)"
---

## What it protects

Cross-site scripting happens when an attacker gets a script into your page, through a comment, a search field or a parameter that the page writes out without escaping. Without a CSP, the browser runs it like your own code: it can read what the visitor types and act as the visitor. A CSP that limits scripts makes the browser refuse code that does not come from where you allow.

## What the program says

The check judges whether the policy stops an injected script. Other directives, such as `img-src` or `style-src`, are shown in the technical details but do not change the result.

| Result | When |
|---|---|
| {{< status "warning" >}} | There is no Content-Security-Policy, or only `Content-Security-Policy-Report-Only`, which reports and blocks nothing. |
| {{< status "warning" >}} | The policy is empty, or has no `script-src` and no `default-src`, so it does not limit scripts. |
| {{< status "warning" >}} | It allows `'unsafe-inline'` without a nonce or a hash, alone or with `'unsafe-eval'`. |
| {{< status "warning" >}} | It lets scripts load from anywhere: `*`, `http:`, `https:` or `data:`. |
| {{< status "warning" >}} | The site sent the same nonce in more than one answer. Whoever reads it once can put it on an injected script. |
| {{< status "review" >}} | It allows `'unsafe-eval'`, so scripts can turn text into code. |
| {{< status "review" >}} | It limits only some kinds of scripts, such as `script-src-elem`, and has no `script-src` or `default-src` for the rest. |
| {{< status "review" >}} | It trusts scripts by a nonce, or by a hash with `'strict-dynamic'`, and has no `base-uri`, so an injected `<base>` tag can make the page load its own scripts from another site. |
| {{< status "review" >}} | The policy uses syntax the program cannot read, or is too long to read. |
| {{< status "pass" >}} | It limits where scripts come from and allows neither inline scripts nor `'unsafe-eval'`. |
| {{< status "notApplicable" >}} | The response is not a page, such as JSON or an image. |

When a page sends more than one policy, browsers apply all of them, so a script has to pass every one. The program judges what all of them together still allow.

The technical details list each policy in its own table: every directive, its sources, and notes on keywords such as `'strict-dynamic'`, `'unsafe-hashes'`, `'wasm-unsafe-eval'`, nonces and hashes. A Report-Only policy is shown apart from the enforced one.

The program gets the page more than once when it [asks as other sites](/checks/cors), and compares the nonces of those answers. A nonce that repeats often means that a cache or a CDN keeps the page. The values are never saved.

## What to send

A policy that limits scripts to your own site:

```
Content-Security-Policy: script-src 'self'; object-src 'none'; base-uri 'none'
```

If the page has inline scripts, move them into files, or mark each one with a nonce that changes on every response, and let those scripts load the rest:

```
Content-Security-Policy: script-src 'nonce-R4nd0m' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```

`object-src 'none'` stops plugins, and `base-uri 'none'` stops an injected `<base>` tag from moving every relative script to another site.

## Change it without breaking the site

A strict policy can block scripts your page needs. Send the new policy as `Content-Security-Policy-Report-Only` first, watch the browser console or the reports, and switch to `Content-Security-Policy` once nothing the page needs is reported. The program shows the Report-Only policy too, and says that it blocks nothing.

## Common mistakes

- `'unsafe-inline'` in `script-src`. It lets every inline script run, including an injected one. A nonce or a hash in the same list makes browsers ignore `'unsafe-inline'`.
- `https:` or `*` in `script-src`. An injected script tag can still load code from any site.
- Two policies from two places, such as the server and the application. Browsers enforce both, so a script must pass every one of them.
- `frame-ancestors`, `report-uri` or `sandbox` in a `<meta>` policy. Browsers ignore all three there, so send them in the header. The program reads both places.
