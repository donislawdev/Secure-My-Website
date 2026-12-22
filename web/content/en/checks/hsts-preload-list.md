---
title: HSTS preload list
linkTitle: HSTS preload list
seoTitle: "HSTS preload list check: is your site on it?"
description: "Check whether your site is on the HSTS preload list, whether it may be removed from it, and why the word preload in the header does nothing on its own."
check: preloadlist
headers: ["Strict-Transport-Security"]
lead: "Browsers carry a list of sites they open only over HTTPS, even on the very first visit."
sources:
  - "[hstspreload.org](https://hstspreload.org/)"
  - "[MDN: Preloading Strict Transport Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security#preloading_strict_transport_security)"
---

## What it is

[Strict-Transport-Security](/checks/strict-transport-security) works from the second visit: a browser has to open the site once to learn that it wants HTTPS only. The HSTS preload list closes that gap. It is built into browsers, so they never send even the first request without encryption.

The word `preload` in the header does not put a site on the list. Somebody also has to submit the domain at hstspreload.org.

## What the program looks at

Only when you turn it on: in the window, tick {{< program "preloadList.option" >}} next to {{< program "check.preloadlist" >}}, and on the command line add `--preload-list`. It is off by default, because the question goes to hstspreload.org, the service behind the list of Chrome, and not to your site. The service learns the name of each host you check, so leave it off for sites that are not public yet.

The program asks once per host in a scan, without a token, and sends nothing but the name of the host. Nothing is asked about an IP address or a name that only works inside a network. A project file never turns it on. Then it compares the answer with the header of the page it read.

## What the program says

| Result | When |
|---|---|
| {{< status "review" >}} | The site is on the list, but the address checked no longer meets what the list asks for, so it may be removed. |
| {{< status "review" >}} | The site is marked for removal from the list. |
| {{< status "review" >}} | The header has the word `preload`, but the site is not on the list. |
| {{< status "info" >}} | The site is not on the list, it waits to be added, or hstspreload.org did not answer. |
| {{< status "pass" >}} | The site is on the list, or a domain above it is. |
| {{< status "notApplicable" >}} | You did not turn the check on, or the address is an IP address or a private name. |

A site that is not on the list is no problem. The people who keep the list recommend HSTS, and do not recommend preloading.

## Before you submit a site

- Every subdomain has to work over HTTPS, also internal ones such as `intranet.example.com`, because the list covers them all.
- Getting off the list takes months, because browsers have to be updated.
- The main domain has to send this header, and its `http://` address has to redirect to HTTPS on the same host:

```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

If you do not plan to submit the site, leave out `preload`. With that word in the header, anybody can submit it for you.
