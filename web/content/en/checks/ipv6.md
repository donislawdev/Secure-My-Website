---
title: Access over IPv6
linkTitle: Access over IPv6
seoTitle: "IPv6 check: can visitors reach your site over IPv6?"
description: "Check whether your site has an IPv6 address in the DNS and accepts connections there, and find a broken AAAA record that makes the site open slowly."
check: ipv6
headers: ["AAAA"]
lead: "IPv6 is the newer kind of internet address. A site without it still works, but one with a broken IPv6 address opens slowly for some visitors."
sources:
  - "[RFC 8305: how browsers choose between IPv6 and IPv4](https://www.rfc-editor.org/rfc/rfc8305)"
  - "[Google: how many people use IPv6](https://www.google.com/intl/en/ipv6/statistics.html)"
---

## What it is

An AAAA record in the DNS gives the IPv6 address of your site, the way an A record gives the IPv4 one. A browser on a network with IPv6 tries it first. When nothing answers there, it turns to IPv4 after a moment, and visitors wait each time.

That is easy to miss. The site was moved, the A record was changed, the AAAA record was forgotten, and at your desk, on a network without IPv6, everything works.

## What the program looks at

The program asks the DNS servers your computer is set to use for the IPv6 addresses of the host, once per host and port in a scan. If your computer has a public IPv6 address itself, it opens a connection to one of them and closes it without sending anything. When the first address does not accept it within a few seconds, it tries a second one.

The report keeps up to five addresses. Nothing is asked about an IP address or a name that only works inside a network.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | The DNS gives an address nobody can reach from the internet, such as one that starts with `fe80:` or `fd`. |
| {{< status "review" >}} | The site has an IPv6 address, and no connection to it was accepted. |
| {{< status "info" >}} | The site has no IPv6 address, or your computer has no IPv6 to try it with, or the DNS servers did not answer. |
| {{< status "pass" >}} | The site has an IPv6 address and accepts connections there. |
| {{< status "notApplicable" >}} | You entered an IP address or a private name, or this run did not check IPv6. |

On a computer without IPv6 the program can only say that the address exists, not that it works.

## What to set

Add an AAAA record only when the server, its firewall and the web server all accept IPv6:

```
www.example.com.  A     192.0.2.10
www.example.com.  AAAA  2001:db8::10
```

When the server moves, change both. If it has no IPv6 any more, remove the AAAA record.
