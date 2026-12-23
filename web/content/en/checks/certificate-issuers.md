---
title: Certificate issuers (CAA)
linkTitle: Certificate issuers (CAA)
seoTitle: "CAA record check: who may issue your certificates"
description: "Check which certificate authorities the DNS of your site allows to issue certificates, and find CAA records that nobody can read or that block everyone."
check: caa
headers: ["CAA"]
lead: "Any certificate authority may issue a certificate for your site, unless its DNS says which ones may."
sources:
  - "[RFC 8659: CAA records in DNS](https://www.rfc-editor.org/rfc/rfc8659)"
  - "[Let's Encrypt: Certificate Authority Authorization](https://letsencrypt.org/docs/caa/)"
---

## What it is

A CAA record in the DNS of a domain names the certificate authorities that may issue certificates for it. Every public authority has to look at it before it issues one, and has to refuse when it is not on the list. That makes it harder to get a certificate for your site from an authority you never use.

## What the program looks at

For an `https://` address, the program asks the DNS servers your computer is set to use, not the site, once per host in a scan. It asks about the host and each domain above it, so `www.example.com`, `example.com` and `com`. The nearest name that has any CAA record decides, the same way an authority reads them.

The report keeps the name where the records were found and up to ten authorities for each kind of certificate. It leaves out the rest, such as the number of your account at an authority. The program also compares the records with the authority that issued the certificate in use, by the [public list of authorities](https://www.ccadb.org/resources) that comes with it. An authority that is not on the list is not compared. Nothing is asked about an IP address or a name that only works inside a network.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | A record has a value that authorities cannot read, such as an address with `https://` or a name with a dot at the end. It allows nobody, so your next certificate may be refused. |
| {{< status "review" >}} | The records name authorities, but not the one that issued the certificate in use, so it has to refuse to renew it. |
| {{< status "review" >}} | There is no CAA record, the records limit nobody, or they allow nobody at all. |
| {{< status "info" >}} | The DNS servers did not answer. |
| {{< status "pass" >}} | The records name the authorities that may issue certificates. |
| {{< status "notApplicable" >}} | You entered an `http://` address, an IP address or a private name, or this run did not check the records. |

## What to publish

```
example.com.  CAA  0 issue "letsencrypt.org"
example.com.  CAA  0 issuewild ";"
```

The first record lets only Let's Encrypt issue certificates for `example.com` and the names under it. The second one stops everybody from issuing wildcard certificates, such as one for `*.example.com`. Leave it out if you use one.

Your certificate authority says which name to write. Add a record for every authority you use, also the one your CDN or hosting uses for you, before the next certificate is due.
