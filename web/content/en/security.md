---
title: What it sends and what it keeps
seoTitle: "Is Secure My Website safe to run? What it sends and keeps"
description: "Exactly what Secure My Website sends to the sites you check, what it saves on your machine, what a report reveals, and how to report a security problem."
lead: "Secure My Website runs on your machine and connects only to the sites you check. This page lists everything it sends and everything it keeps."
---

## What it sends

- `GET` requests to the addresses you enter. Response bodies are not read. Without a token it follows up to five redirects within the same site, or from `http://` to `https://` on the same host. Redirects to another host, or from HTTPS back to HTTP, are reported, not followed.
- No cookies, no JavaScript, no retries and no proxy. Certificates are always verified, and there is no switch to turn that off.
- One `HEAD` request to `/` over HTTP/3, without a token, only when you turn on the HTTP/3 check.
- `robots.txt` and sitemaps of the same site, without a token, only when you ask it to find pages.
- A [Bearer token](/docs/bearer-token) only to the HTTPS addresses you entered, never after a redirect.

It does not try passwords, send attack payloads or look for hidden pages. Still, check your own sites or sites you have permission to check, and send a token only to the API it belongs to.

## What it keeps

- No telemetry, no update check, no account and no scan history.
- Files only when you save a report, a project or a list of addresses. A file that already exists is never replaced, and a file is written in full before it gets its name.
- A small `settings.json` with the language you chose in the window. It lives in the settings folder of the app: `%APPDATA%\dev.donislaw.securemywebsite` on Windows, `~/Library/Application Support/dev.donislaw.securemywebsite` on macOS and `~/.config/dev.donislaw.securemywebsite` on Linux.

GitHub and Donate in the top bar of the window open a page in your browser only when you select them.

## What a report can reveal

A report keeps each address with its path, the address the response came from, the names on the certificate, the hosts a Content-Security-Policy or CORS allows, cookie names and domains, and software names from headers. Together they can name internal hosts. It leaves out the part of an address after `?` or `#`, cookie values, the values of other headers and the token, unless you ask to include the token. Look through a report before you share it.

The HTML report runs no script and loads nothing when opened. Its own Content-Security-Policy blocks every request.

## Report a security problem

A security problem in the program itself goes through GitHub's private vulnerability reporting, on the [Security tab of the repository](https://github.com/donislawdev/Secure-My-Website/security/advisories/new), not a public issue. The [security policy](https://github.com/donislawdev/Secure-My-Website/blob/main/SECURITY.md) says what is in scope.

## Read the code

Secure My Website is open source under GPL-3.0. Every request it makes is in the [repository](https://github.com/donislawdev/Secure-My-Website), and you can build it yourself from the same code.
