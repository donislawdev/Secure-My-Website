---
title: Honest limits
seoTitle: "What Secure My Website does not check"
description: "What Secure My Website does not see: no JavaScript, no sign-in through a browser, no proxy, up to 20 pages, and not a vulnerability scanner."
lead: "A tool that quietly does less than it seems to is worse than one that says so. This is what Secure My Website does not do."
---

## One page per address, without a browser

It reads the headers and the HTML of the page as they arrive. It does not run JavaScript, click through the site or sign in through a browser. A header that appears only after sign-in, or a cookie a script sets, is not seen. For an API, a [Bearer token](/docs/bearer-token) gets the signed-in response.

## What the site declares, not what a browser does with it

A policy can be right on paper and still break the page, or be undone by the page's own code. For CORS it asks as a few made-up sites, so it does not find a rule that lets in some other name. Try a change in a browser before you rely on it.

## Not a vulnerability scanner

{{< program "status.pass" >}} means the checked headers are set the way the guidance recommends. It says nothing about the code, the server or the data behind them. There is no overall score, on purpose.

## Mail, DNSSEC and IPv6

[SPF](/checks/spf), [DMARC](/checks/dmarc), [MTA-STS](/checks/mta-sts) and [DNSSEC](/checks/dnssec) are read for the registered domain of the site. When your mail uses another domain, check a site under that one. The program does not connect to mail servers and does not check DNSSEC signatures, only the keys. Whether a site [works over IPv6](/checks/ipv6) it can tell only from a computer that has IPv6.

## Each page can send different headers

An error page, a login page or a page behind another CDN rule may differ from the home page. Check the pages that matter, or let **{{< program "pages.find" >}}** suggest them.

## A sample, not a crawl

One scan checks up to {{< fact "maxScanAddresses" >}} addresses. **{{< program "pages.find" >}}** reads the links of the one page you give it, not of the pages behind them.

## No proxy

It connects straight to the site and does not use the system proxy or `HTTPS_PROXY`. On a network that reaches the web only through a proxy, it can check internal sites but not outside ones.

## The file formats are not frozen yet

A later release may still change the JSON report and the project file, and its notes will say how.

## The window was tried by hand on Windows

On macOS and Linux it is built and tested automatically on every change.
