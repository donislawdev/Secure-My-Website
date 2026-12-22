---
title: Forged mail (DMARC)
linkTitle: Forged mail (DMARC)
seoTitle: "DMARC record check: is your domain easy to forge?"
description: "Check the DMARC record of your domain: whether it exists, its policy (none, quarantine or reject), its subdomains, test mode, and mistakes receivers skip."
check: dmarc
headers: ["DMARC"]
lead: "DMARC tells mail servers what to do with a message that only pretends to come from your domain."
sources:
  - "[RFC 9989: DMARC](https://www.rfc-editor.org/rfc/rfc9989)"
  - "[Google: Set up DMARC](https://knowledge.workspace.google.com/admin/security/set-up-dmarc)"
---

## What it is

A message can show your domain as the sender although you never sent it. DMARC is a TXT record at `_dmarc.example.com` that asks receivers to check it: the message has to pass SPF or carry a DKIM signature, for the same domain people see as the sender. For a message that passes neither, the record names a policy:

- `none` - deliver it as usual, and only send reports,
- `quarantine` - treat it as suspicious, which usually means the spam folder,
- `reject` - refuse it.

## What the program looks at

The program takes the registered domain of the address, so `example.com` for `www.example.com`, and asks the DNS servers your computer is set to use, once per domain in a scan. When the domain has no record, the one of the ending above it counts, such as `_dmarc.bank` for `example.bank`, because receivers look there too.

The report keeps the policy and whether the record asks for reports, not the addresses the reports go to. DKIM signatures are not checked, because they are in the messages. Nothing is asked about an IP address or a name that only works inside a network.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | There are two records, the record does not start with `v=DMARC1`, or its policy cannot be read. Receivers then do nothing about forged mail. |
| {{< status "review" >}} | There is no DMARC record, or its policy is `none`. |
| {{< status "review" >}} | The record is in test mode (`t=y`), or it leaves subdomains such as `news.example.com` without protection. |
| {{< status "info" >}} | The DNS servers did not answer. |
| {{< status "pass" >}} | The policy is `quarantine` or `reject`, for the subdomains too. |
| {{< status "notApplicable" >}} | The site uses a name many sites share, such as one under `github.io`, an IP address or a private name, or this run did not check mail. |

## What to publish

Start with a policy that changes nothing and sends you reports:

```
_dmarc.example.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
```

Read the reports for a few weeks. They name every service that sends mail for your domain, and say whether it passes. When all of your own do, change `none` to `quarantine`, and later to `reject`.

A domain that sends no mail can start with the strictest policy:

```
_dmarc.example.com.  TXT  "v=DMARC1; p=reject"
```

DMARC needs [SPF](/checks/spf) or DKIM to be set up first. With neither, your own mail does not pass.
