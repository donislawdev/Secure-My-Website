---
title: security.txt
linkTitle: security.txt
seoTitle: "security.txt check: Contact and Expires as RFC 9116 asks"
description: "Check your site's /.well-known/security.txt: whether it has a Contact, a valid Expires that has not passed, and a Canonical address, as RFC 9116 requires."
check: securitytxt
headers: ["/.well-known/security.txt"]
lead: "Someone who finds a flaw in your site wants to tell you. security.txt is the one place they look for how."
sources:
  - "[RFC 9116: security.txt](https://www.rfc-editor.org/rfc/rfc9116)"
  - "[securitytxt.org](https://securitytxt.org/)"
---

## What it is

A short text file at `/.well-known/security.txt` that says how to report a security problem. Without it, a researcher has to guess an address, and a report can end up in a general inbox or nowhere.

## What the program looks at

For an `https://` address, the program reads `https://<your site>/.well-known/security.txt` once per host in a scan, without your token, and up to 32 KB. It follows redirects only within the same site. The report keeps the first five contacts and the expiry date, nothing else from the file. An OpenPGP signature is recognized but not verified.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | The file has no `Contact`, or its `Expires` has passed. |
| {{< status "review" >}} | There is no file, the answer is a web page instead of text, the file is too large or has no single valid `Expires`, it redirects to another site, its `Canonical` names other addresses, or a contact uses `http://`. |
| {{< status "info" >}} | `Expires` is more than a year away, or the address did not answer. |
| {{< status "pass" >}} | The file has a contact and an expiry date that has not passed. |
| {{< status "notApplicable" >}} | You entered an `http://` address, or this run did not check the file. |

## What to publish

```
Contact: mailto:security@example.com
Expires: 2027-12-31T23:00:00Z
Canonical: https://example.com/.well-known/security.txt
Preferred-Languages: en, pl
```

Serve it as `text/plain`. Set `Expires` less than a year ahead and renew it when you check that the contact still works.
