---
title: Mixed content
linkTitle: Mixed content
seoTitle: "Mixed content check: http:// scripts, images and forms on HTTPS"
description: "Check whether an HTTPS page loads scripts, stylesheets, frames, images or sends forms over plain http://, which browsers block or which leaks what visitors type."
check: mixed
headers: []
lead: "An HTTPS page is only as private as the least protected thing it loads. One http:// script or form undoes the encryption of the rest."
sources:
  - "[W3C: Mixed Content](https://www.w3.org/TR/mixed-content/)"
  - "[MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Mixed_content)"
  - "[MDN: upgrade-insecure-requests](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/upgrade-insecure-requests)"
---

## What it protects

A script or stylesheet fetched over `http://` can be changed on the way and then runs inside your page. Browsers block it, so that part of the page breaks. Images and video over `http://` are upgraded or blocked. A form that sends to `http://` hands what visitors type, such as a password, to anyone on the network.

## What the program looks at

The HTML of the page, read safely and in bounded size: the addresses of scripts, stylesheets, frames, embedded objects, images, audio, video and forms, resolved the way the browser resolves them. Addresses on your own computer, such as `localhost`, are skipped, because browsers trust them. Scripts that other scripts add are not seen.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | A form sends to `http://`, or a script, stylesheet, frame or object loads over `http://`. |
| {{< status "review" >}} | Images, audio or video load over `http://`. |
| {{< status "info" >}} | The page refers to `http://`, but its `upgrade-insecure-requests` makes browsers use HTTPS. Or only part of the page could be read. |
| {{< status "pass" >}} | Nothing on the page uses an `http://` address. |
| {{< status "notApplicable" >}} | The page itself is on plain HTTP, or its HTML could not be read. |

The technical details list the first addresses of each kind, without the part after `?`.

## What to do

Change the addresses to `https://`, or to addresses relative to your site, such as `/img/logo.png`. If you cannot change them all at once, the CSP directive below makes browsers request them over HTTPS:

```
Content-Security-Policy: upgrade-insecure-requests
```

It works only where the file is also available over HTTPS, so test the page after adding it.
