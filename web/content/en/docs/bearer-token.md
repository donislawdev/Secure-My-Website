---
title: Check an API with a Bearer token
linkTitle: Bearer token
seoTitle: "Check the security headers of an API with a Bearer token"
description: "Check the headers of a signed-in API response with a Bearer token: where the token goes, where it never goes, and how reports leave it out."
lead: "A header that appears only for a signed-in user is not in an anonymous response. For an API, a Bearer token gets the signed-in response."
---

## Use a token

In the window, choose **{{< program "auth.bearer" >}}** under **{{< program "auth.mode" >}}** and paste the token into **{{< program "auth.token" >}}**, without the `Bearer ` prefix. In the command line, with the token in a file, pipe that file into the program. This works in PowerShell, bash and zsh. In the Windows Command Prompt, write `type` instead of `cat`:

```
cat token.txt | secure-my-website https://api.example.com/account --bearer-stdin --json
```

## Where the token goes

- In one `GET` request to each address you entered, over HTTPS with a verified certificate.
- Never after a redirect, even within the same site.
- Several addresses can share it only when they use the same scheme, host and port.
- Never while finding pages, so not to the page it reads links from, `robots.txt` or a sitemap, and never to the HTTP/3 check.

There is no token argument or environment variable, so the token stays out of shell history, and the command line refuses to read it from a terminal. The window clears the field when the scan starts and keeps the token only in memory, for that scan.

## What it shows

With a token, the [response caching check](/checks/response-caching) judges whether a CDN or a browser may keep the signed-in response, where somebody else could get it. The other checks read the signed-in response the same way as an anonymous one.

A `200` answer does not prove that the server accepted the token, and the token is never decoded, checked or refreshed. A `401` or `403` answer is still a report.

## Reports leave it out

Saved reports leave the token out. To include it as plain text in one file, tick the box for it just before saving, or add `--include-token` together with `--output`. A project file never holds the token.
