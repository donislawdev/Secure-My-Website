---
title: Redirect from HTTP to HTTPS
linkTitle: HTTP to HTTPS redirect
seoTitle: "HTTP to HTTPS redirect check: port 80 and the first hop"
description: "Check what http:// of your site does: whether port 80 moves visitors straight to HTTPS on the same host, or serves a page without encryption."
check: redirect
headers: ["Location"]
lead: "People still type addresses without https://, and old links still point to http://. What your site answers there decides whether that first visit stays unencrypted."
sources:
  - "[RFC 6797: HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797)"
  - "[HSTS preload list: requirements](https://hstspreload.org/)"
  - "[MDN: Redirections in HTTP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Redirections)"
---

## What it protects

A request to `http://` travels without encryption, so anyone on the same network can read it and answer in the site's place. A redirect cannot make that first request safe, but it keeps it to one: the browser moves to HTTPS at once, and from then on HSTS keeps it there.

## What the program looks at

For an `https://` address, the program sends one request to `http://` of the same host, on port 80 at path `/`, once per host in a scan and never with a token. It follows redirects on that host only, and records each address on the way without the part after `?`.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | `http://` answers with a page and does not move visitors to HTTPS. |
| {{< status "review" >}} | HTTPS comes only after another unencrypted step, or the first step goes to another host, or the redirect could not be followed to the end. |
| {{< status "review" >}} | `http://` answered with an error, such as 403. Some sites refuse programs and redirect browsers, so open the address in a browser to see what visitors get. |
| {{< status "pass" >}} | The first answer moves visitors to HTTPS on the same host, or nothing answers on port 80. |
| {{< status "info" >}} | Port 80 did not answer in time, or it takes the connection and closes it without an answer. |
| {{< status "notApplicable" >}} | You entered an `http://` address, which HTTPS transport judges, or this run did not check `http://`. |

The HSTS preload list asks for the same thing: the first redirect from `http://` must go to HTTPS on the same host. The HSTS check uses this result for its preload readiness.

## What to send

Answer every request on port 80 with a permanent redirect to the same address over HTTPS:

```
# nginx
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

# Apache
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
```

Send `www.example.com` to `https://www.example.com/` first, and only then, over HTTPS, to `https://example.com/` if that is the address you use. Jumping to another host in the first step skips this host's HSTS.
