---
title: Encrypted mail (MTA-STS)
linkTitle: Encrypted mail (MTA-STS)
seoTitle: "MTA-STS check: is mail to your domain encrypted?"
description: "Check the MTA-STS policy of your domain: the DNS record, the policy file, its mode and lifetime, and mail servers it leaves out, which lose mail."
check: mtasts
headers: ["MTA-STS"]
lead: "MTA-STS tells other mail servers to deliver mail to your domain only over an encrypted connection."
sources:
  - "[RFC 8461: MTA-STS](https://www.rfc-editor.org/rfc/rfc8461)"
  - "[RFC 8460: reports about failed encryption](https://www.rfc-editor.org/rfc/rfc8460)"
  - "[Google: About MTA-STS and TLS reporting](https://support.google.com/a/answer/9261504)"
  - "[Microsoft: Enhance mail flow with MTA-STS](https://learn.microsoft.com/en-us/purview/enhancing-mail-flow-with-mta-sts)"
---

## What it is

Mail servers encrypt mail to each other when both can. If somebody on the way hides that the receiver can, the sender delivers the message without encryption, and nobody notices.

With MTA-STS, a domain publishes a small file over HTTPS that names its mail servers and asks senders to deliver only to them, encrypted, or not at all. A TXT record in the DNS says that the file exists. Senders remember the policy for the time the file gives.

## What the program looks at

The program takes the registered domain of the address, so `example.com` for `www.example.com`, and asks the DNS servers your computer is set to use, once per domain in a scan, for its mail servers, its MTA-STS record and its TLS-RPT record, which asks for reports about failed encryption. When there is an MTA-STS record, it downloads the policy file the way a mail server does: one `GET` without redirects, with a valid certificate. Then it compares the names in the file with the mail servers of the domain.

It does not connect to the mail servers, so it does not check whether they offer encryption. The report keeps the mode, the lifetime and the names of up to five mail servers the policy leaves out, not the addresses that get reports. Nothing is asked about an IP address or a name that only works inside a network.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | The policy is in force and leaves out a mail server of the domain. Senders that follow it do not deliver mail there. |
| {{< status "warning" >}} | Senders cannot use the DNS record, or cannot download or read the policy file. |
| {{< status "review" >}} | The policy is in test mode, or senders forget it in less than a day or keep it for more than a year. |
| {{< status "info" >}} | There is no MTA-STS policy, it is switched off, or the DNS servers did not answer. |
| {{< status "pass" >}} | The policy is in force and names every mail server. |
| {{< status "notApplicable" >}} | The domain takes no mail, the site uses a name many sites share, an IP address or a private name, or this run did not check mail. |

## What to publish

Start in test mode, with a line for each mail server of the domain. The file goes to `https://mta-sts.example.com/.well-known/mta-sts.txt`:

```
version: STSv1
mode: testing
mx: mail.example.com
mx: *.backup.example.net
max_age: 604800
```

Then add the record that says the file exists, and one that asks for reports:

```
_mta-sts.example.com.   TXT  "v=STSv1; id=20260101"
_smtp._tls.example.com. TXT  "v=TLSRPTv1; rua=mailto:tls@example.com"
```

When the reports show no problems, change the mode to `enforce`. Change the `id` each time the file changes, so senders download it again. Add a new mail server to the file before you add it to the DNS.

[SPF](/checks/spf) and [DMARC](/checks/dmarc) protect the mail your domain sends. MTA-STS protects the mail it gets.
