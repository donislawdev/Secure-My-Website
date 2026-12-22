---
title: Mail senders (SPF)
linkTitle: Mail senders (SPF)
seoTitle: "SPF record check: who may send mail for your domain"
description: "Check the SPF record of your domain: whether it exists, whether it has a mistake or too many DNS lookups, and what happens to mail from other servers."
check: spf
headers: ["SPF"]
lead: "SPF is a line in the DNS of your domain that names the servers allowed to send its mail."
sources:
  - "[RFC 7208: Sender Policy Framework](https://www.rfc-editor.org/rfc/rfc7208)"
  - "[Google: Set up SPF](https://knowledge.workspace.google.com/admin/security/set-up-spf)"
---

## What it is

Anybody can write your domain into the sender of a message. An SPF record, a TXT record in the DNS of the domain that starts with `v=spf1`, names the servers that may send for it. The server that receives a message compares, and trusts a message from any other server less.

## What the program looks at

The program takes the registered domain of the address, so `example.com` for `www.example.com`, and asks the DNS servers your computer is set to use, once per domain in a scan. It reads the record the way a mail server does and follows every record it includes, such as the one of your mail provider. A mistake in an included record breaks yours too.

If your mail uses another domain than your site, check a site under that domain. The report keeps what the record says about other servers and the part that is broken. It leaves out the servers the record names. Nothing is asked about an IP address or a name that only works inside a network.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | Any server on the internet may send, for example because the record ends with `+all`. |
| {{< status "warning" >}} | There are two records, the record has a mistake, or it needs more than 10 DNS lookups. Mail servers then give up on it, so it protects nothing, and your own mail may be refused. |
| {{< status "review" >}} | There is no SPF record, or it does not say what to think of the servers it leaves out. |
| {{< status "info" >}} | A DNS server did not answer, so the record could not be read to its end. |
| {{< status "pass" >}} | The record names your servers and ends with `~all` or `-all`. |
| {{< status "notApplicable" >}} | The site uses a name many sites share, such as one under `github.io`, an IP address or a private name, or this run did not check mail. |

## What to publish

```
example.com.  TXT  "v=spf1 include:_spf.google.com ~all"
```

Your mail provider says which `include` to write. Keep one record for the domain, with one `include` for each service that sends mail for you, such as a newsletter or a shop. `~all` asks receivers to treat mail from any other server as suspicious, `-all` to refuse it.

A domain that sends no mail is easy to protect:

```
example.com.  TXT  "v=spf1 -all"
```

SPF alone does not stop a forged sender, because it checks an address people do not see. [DMARC](/checks/dmarc) connects it to the one they do.
