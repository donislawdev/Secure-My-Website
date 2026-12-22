---
title: Check several pages
seoTitle: "Check security headers on several pages or a sitemap"
description: "Check up to 20 pages of a site in one scan, from a list or a file, or let the program find a sample of pages in the site's sitemaps."
lead: "Each page of a site can send different headers. One scan checks up to 20 addresses and writes one report."
---

## Why more than one page

An error page, a login page or a page behind another CDN rule may send different headers from the home page. A cookie is often set only by the login page, and HSTS sometimes only by the home page. Check the pages that matter, or let the program suggest them.

## Add addresses

One scan checks up to {{< fact "maxScanAddresses" >}} addresses, one after another in the order you give them, and writes one report.

- **In the window**, select **{{< program "scan.add" >}}**, or paste a list with one address per line into an address field.
- **In the command line**, give several addresses, or a UTF-8 file with one address per line to `--url-list`. Blank lines and lines that start with `#` are skipped, and the file can be up to 8 MiB.

```
secure-my-website https://example.com/ https://example.com/login
secure-my-website --url-list pages.txt
```

The whole list is checked before the first request. A wrong address, an address that is on the list twice or more than {{< fact "maxScanAddresses" >}} addresses stop the scan with `2`, and the message names the address or the line of the file. Two addresses that differ only after `?` or `#` count as one, because the report does not keep that part.

Each address has its own time. The page with its redirects, `http://` and security.txt of the site, the requests as other sites and the DNS questions about mail each stop after 15 seconds, and the DNS question about certificates after 8, so an address can take about a minute, and several minutes more with exposed files. The window shows which address it is checking, what that address waits for and how long the scan has run. When one fails, the scan goes on, the report says why that address has no result, and the command line ends with `3`.

## Find the pages to check

**{{< program "pages.find" >}}** in the window, or `--sitemap` in the command line, reads the sitemaps of a site: the `Sitemap:` lines of its `robots.txt`, or `/sitemap.xml` when there are none, and the sitemap index files they lead to. It asks only the same site, never sends a token, and stops after 50 sitemaps or 60 seconds.

A file works too: a sitemap (`.xml` or `.xml.gz`), a CSV file or a text list, up to 50 MiB, and reading it sends nothing. In a CSV file the addresses come from a column named `url` or `address`, or else from the first column of full addresses. Save it as UTF-8. Up to 10,000 pages are kept.

```
secure-my-website --sitemap https://example.com/ --html --output pages.html
secure-my-website --pages-from pages.csv --save-url-list pages.txt
secure-my-website --url-list pages.txt
```

## The suggested sample

The sample is the home page, then one page from each section of the site and each level under it, up to {{< fact "maxScanAddresses" >}}. It is a starting point, not every kind of page the site has.

The window lists the pages it found by section with the sample selected. Filter the list, change the selection and select **{{< program "pages.use" >}}**. Nothing is checked until you select **{{< program "inspect.start" >}}**. In the command line, `--save-url-list FILE` saves every page found instead, with the suggested pages active and the others commented out with `#`, ready to edit and check with `--url-list`.

It is a sample, not a crawl: the program does not follow links between pages.
