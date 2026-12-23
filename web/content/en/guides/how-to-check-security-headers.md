---
title: How to check the security headers of a website
seoTitle: "How to check the security headers of a website"
description: "Three ways to check the security headers of a website: the browser's developer tools, curl, and a checker that explains each header and what to fix."
lead: "Security headers are part of every response your site sends. You can read them in a browser, in a terminal, or with a tool that also tells you what they mean."
sources:
  - "[MDN: HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
  - "[curl manual](https://curl.se/docs/manpage.html)"
---

## What you are looking for

Security headers tell the browser how to protect the visitors of a page. The ones that matter most:

| Header | What it does |
|---|---|
| `Strict-Transport-Security` | Keeps browsers on HTTPS for the site. |
| `Content-Security-Policy` | Limits which scripts the page may run. |
| `X-Content-Type-Options` | Stops browsers from guessing a file's type. |
| `X-Frame-Options` or `frame-ancestors` | Stops other sites from showing the page in a frame. |
| `Referrer-Policy` | Limits how much of the page's address other sites see. |
| `Set-Cookie` attributes | `Secure`, `HttpOnly` and `SameSite` protect the session. |

[The cheat sheet](/guides/security-headers-cheat-sheet) gives a value to start from for each one.

## In the browser

1. Open the page, then the developer tools: F12, or Ctrl+Shift+I (Cmd+Option+I on a Mac).
2. Select the **Network** tab and reload the page.
3. Select the first request, the page itself, and read **Response Headers**.

This shows what the browser received, after every redirect, with your cookies and your sign-in. It does not tell you whether a value is good, and the list is long: you have to know what to look for.

## In a terminal

```
curl -sI https://example.com/
```

`-I` asks for the headers only, with a `HEAD` request. Some servers answer `HEAD` differently from `GET`, so to see the headers of a real `GET`:

```
curl -s -D - -o /dev/null https://example.com/
```

Add `-L` to follow redirects and see the headers of every step. On Windows, `curl.exe` comes with the system, and `-o NUL` replaces `-o /dev/null`.

## With a checker

A checker reads the same headers and tells you what each one means. Secure My Website, which this site is about, does that on your own machine:

```
secure-my-website https://example.com/
```

It answers with one sentence, the problems to fix first, and a result for each of [twenty-seven checks](/checks), each with the header to send. Because it runs locally, it reaches a staging server, `localhost` or a site in your company network, and the address goes nowhere else, unless you turn on the question about the HSTS preload list. It also checks [several pages at once](/docs/several-pages) and [runs in CI](/docs/ci).

## Check more than the home page

Different pages can send different headers. Check at least:

- the page a visitor lands on after the `http://` address redirects,
- the login page and a page behind it, where session cookies are set,
- an error page, such as an address that does not exist,
- an API response, if the site has an API.

## After a change

Check again after every change to the server, the proxy or the CDN. A header added in one place can be removed in another, and a CDN rule can apply to some pages only. In CI, a [baseline](/docs/ci) makes the build fail when a header gets worse.
