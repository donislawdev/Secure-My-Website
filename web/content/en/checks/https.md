---
title: HTTPS and the certificate
linkTitle: HTTPS
seoTitle: "HTTPS and TLS certificate check"
description: "Check whether a page loads over HTTPS with a valid certificate, which TLS version it uses, and why a plain HTTP page is the first thing to fix."
check: https
headers: ["HTTPS", "TLS"]
lead: "HTTPS encrypts everything between the browser and your server. Every other protection on this site depends on it."
sources:
  - "[MDN: Transport Layer Security](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Transport_Layer_Security)"
  - "[Let's Encrypt: Getting started](https://letsencrypt.org/getting-started/)"
  - "[OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)"
---

## What it protects

Over plain HTTP, anyone on the same network as a visitor, such as a public Wi-Fi, can read and change what the visitor sends and receives: passwords, cookies, the page itself. HTTPS encrypts the connection and proves, with a certificate, that the visitor talks to your server.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | The page loads over plain HTTP. |
| {{< status "pass" >}} | The page loads over HTTPS with a valid certificate. |
| {{< status "pass" >}} | The address starts with `http://` and the site moves the visitor to HTTPS on the same host. The result notes that the first request still went out unencrypted. |

The program always verifies certificates, and there is no switch to turn that off. A certificate the system does not trust, one that has expired or one issued for another name stops the request: the address gets no result, and the message says why. The technical details show the TLS version, the HTTP version and the names and dates of the certificate.

## What to do

Serve every page over HTTPS with a valid certificate, for example a free one from [Let's Encrypt](https://letsencrypt.org/), and redirect every `http://` address to `https://`. Then send [Strict-Transport-Security](/checks/strict-transport-security), so browsers stop trying plain HTTP at all.

In nginx, a server block that only redirects looks like this:

```
server {
    listen 80;
    server_name example.com;
    return 301 https://example.com$request_uri;
}
```

Use `https://` in your own links, bookmarks and API clients too, so even the first request is encrypted.

## A site on localhost or an internal network

A site on plain HTTP can be checked too. HTTPS transport is then {{< program "status.warning" >}}, which is the honest answer for a site visitors reach over a network. For a development server only you use, it is expected.
