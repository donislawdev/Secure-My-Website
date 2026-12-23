---
title: Signed DNS (DNSSEC)
linkTitle: Signed DNS (DNSSEC)
seoTitle: "DNSSEC check: is the DNS of your domain signed?"
description: "Check whether the DNS of your domain is signed with DNSSEC, and find a DS record that does not fit its keys, which makes the site vanish for some visitors."
check: dnssec
headers: ["DNSSEC"]
lead: "DNSSEC signs the answers the DNS gives about your domain, so that a forged one can be told apart."
sources:
  - "[RFC 9364: DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc9364)"
  - "[RFC 9905: SHA-1 in DNSSEC is deprecated](https://www.rfc-editor.org/rfc/rfc9905)"
  - "[ICANN: What is DNSSEC and why is it important?](https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en)"
---

## What it is

A browser asks the DNS for the address of your server, and the answer is usually not protected. Somebody who can forge it sends your visitors to another server. HTTPS then shows them an error, but mail and other services may not notice.

With DNSSEC, your DNS provider signs every answer, and the domain above yours, such as `com`, confirms the key in a DS record. DNS servers that check signatures refuse an answer that does not fit. A mistake is worse than no signature at all: when the DS record names a key the domain does not have, those servers refuse every answer, and the site stops existing for the people who use them.

## What the program looks at

The program takes the registered domain of the address, so `example.com` for `www.example.com`, and asks the DNS servers your computer is set to use, once per domain in a scan, for the keys of the domain (DNSKEY) and for the ones the domain above it names (DS). One key with the same number and algorithm in both places is enough.

The report keeps the numbers of up to ten keys from each place and the algorithm of the ones that fit. The signatures themselves are not checked, so an expired one is not found. Nothing is asked about an IP address or a name that only works inside a network.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | The domain above names a key the domain does not have. DNS servers that check signatures refuse every answer about it. |
| {{< status "review" >}} | The only keys that fit use an old algorithm, such as RSA with SHA-1. More and more DNS servers skip such signatures. |
| {{< status "review" >}} | The answers are signed, but the domain above does not confirm any key, so nobody can check them. |
| {{< status "info" >}} | The domain is not signed, or the DNS servers did not give its keys. |
| {{< status "pass" >}} | The domain is signed, and the domain above it confirms the key. |
| {{< status "notApplicable" >}} | The site uses a name many sites share, such as one under `github.io`, an IP address or a private name, or this run did not check the keys. |

## What to set

Choose ECDSA P-256 with SHA-256 (number 13) when the provider asks for an algorithm. RSA with SHA-256 (number 8) is fine too.

Turn on signing at your DNS provider first. It shows a DS record with a long code at the end, which you then add at the registrar where you bought the domain. With one company for both, it is often a single switch.

```
example.com.  DS  12345 13 2 3F1A6C0E...
```

Before you move the domain to another DNS provider, remove the DS record and wait until it is gone from the DNS, which can take a day or two. Then move, and add the new one.
