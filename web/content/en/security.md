---
title: What it sends and what it keeps
seoTitle: "Is Secure My Website safe to run? What it sends and keeps"
description: "Exactly what Secure My Website sends to the sites you check, what it saves on your machine, what a report reveals, and how to report a security problem."
lead: "Secure My Website runs on your machine, connects only to the sites you check and to the address where their domain keeps its mail encryption policy, asks the DNS servers of your computer, or the ones of the domain itself, about them, and asks one other service only when you turn that on. This page lists everything it sends and everything it keeps."
---

## What it sends

- `GET` requests to the addresses you enter. Without a token it follows up to five redirects within the same site, or from `http://` to `https://` on the same host. Redirects to another host, or from HTTPS back to HTTP, are reported, not followed.
- Of the final page, it reads the HTML, up to 2 MB, only to see what the page loads: the addresses of its scripts, styles, images, frames and forms, and its `<meta>` tags. It runs no script and loads none of those addresses. Compressed pages are not read.
- For an `https://` address, one `GET` of `http://` of the same host (port 80, path `/`), and one `GET` of `/.well-known/security.txt` over HTTPS, each once per host in a scan and never with a token. The request to `http://` is not encrypted, so others on the network can see the host name and the answer.
- For an `https://` address, one or two connections to the site that offer only TLS 1.1 and TLS 1.0, once per host in a scan, to see whether the server still accepts these [old versions](/checks/https). Each one is closed after the first answer. It carries the name of the host, like every connection to a site, and no request, token or cookies.
- For an `https://` address, questions to the DNS servers your computer is set to use about the CAA records of the host and of each domain above it, once per host in a scan. They are not encrypted, like most DNS questions. Nothing is asked about an IP address or a name that only works inside a network, such as `localhost`.
- Questions to the same DNS servers about the [SPF](/checks/spf) and [DMARC](/checks/dmarc) records of the registered domain of each address, such as `example.com` for `www.example.com`: the TXT records of the domain, of `_dmarc.example.com` and `_dmarc.com`, and of the names its SPF record includes, once per domain in a scan.
- Questions to the same DNS servers about the mail servers of that domain, its [MTA-STS](/checks/mta-sts) record at `_mta-sts.example.com` and the TXT record at `_smtp._tls.example.com`, once per domain in a scan. When there is an MTA-STS record, one `GET` of `/.well-known/mta-sts.txt` on the `mta-sts` name of the domain, such as `mta-sts.example.com`, the address every mail server gets the policy from, without a token and without redirects. It never connects to a mail server.
- Questions to the same DNS servers about the [DNSSEC](/checks/dnssec) keys of that domain and the ones the domain above it names, once per domain in a scan.
- Questions to the same DNS servers about the [IPv6](/checks/ipv6) addresses of each host, once per host and port in a scan. If your computer has a public IPv6 address itself, the program opens a connection to one of them and closes it without sending anything, and tries a second one when the first does not accept it.
- When those DNS servers cannot give a long answer whole, as many home routers cannot, the same question goes to up to three DNS servers of the domain itself, the ones every DNS server gets the answer from. Only public addresses are asked.
- For an `https://` address, up to four more `GET` requests of the address the check ended on, each naming another site in the `Origin` header, to see which sites may read the response: `https://secure-my-website.invalid`, `null`, the host name followed by `.secure-my-website.invalid`, and `http://` of the same host. Never with a token, no redirects followed, and only the CORS headers of the answers are read. When the first one may read the response, or the site answers 429 (too many requests), the others are not sent.
- After those, one `OPTIONS` request, the question a browser asks before it lets a page of another site send something a form cannot, such as JSON. It asks as `https://secure-my-website.invalid`, carries no token, cookies or data, follows no redirects and changes nothing on the site. It is not sent after a 429 answer.
- No cookies, no JavaScript, no retries and no proxy. Certificates are always verified, and there is no switch to turn that off.
- One `HEAD` request to `/` over HTTP/3, without a token, only when you turn on the HTTP/3 check.
- Only when you turn on the [HSTS preload list](/checks/hsts-preload-list), one `GET` to `https://hstspreload.org` for each public host of a scan, without a token. It names the host, never the rest of the address, so the service learns which sites you check. A project file never turns it on.
- Only when you turn on [looking for exposed files](/checks/exposed-files), one `GET` for a page that does not exist, to see whether the error page shows debug details, and one for each of {{< fact "exposedFiles" >}} files that should never be public, such as `/.env` and `/.git/HEAD`, once for each site of the scan, then the same in the first folder of each address, such as `/app/`, in at most {{< fact "exposedFilesMaxFolders" >}} folders of a site, then one for each of at most {{< fact "exposedFilesMaxListingFolders" >}} folders each page loads files from, such as `/assets/js/`, to see whether it shows a list of its files, then one for the source map of each of at most {{< fact "exposedFilesMaxSourceMaps" >}} scripts each page loads, such as `/assets/app.js.map`. For Spring Boot it asks for the list of endpoints, never for the memory dump itself. Never with a token or cookies, no redirects followed, and at most 8 KB of each answer is read and then dropped. The report keeps only which files and maps could be downloaded and which folders show a list, never what is in them. It asks for one at a time, and for up to four at once when the site answers slowly. After a 429 answer or a request with no answer, it asks for no more. A project file never turns it on.
- One page, `robots.txt` and the sitemaps of the same site, without a token, only when you ask it to [find pages](/docs/several-pages). The links of that page are listed, not opened.
- A [Bearer token](/docs/bearer-token) only to the HTTPS addresses you entered, never after a redirect.

It does not try passwords or send attack payloads, and it looks for files that should not be public only when you turn that on, and then for {{< fact "exposedFiles" >}} well-known names. Attackers look for the same files, so the security tools of a site may block your address for a while. Still, check your own sites or sites you have permission to check, and send a token only to the API it belongs to.

## What it keeps

- No telemetry, no update check, no account and no scan history.
- Files only when you save a report, a project or a list of addresses. A file that already exists is never replaced, and a file is written in full before it gets its name.
- A small `settings.json` with the language you chose in the window. It lives in the settings folder of the app: `%APPDATA%\dev.donislaw.securemywebsite` on Windows, `~/Library/Application Support/dev.donislaw.securemywebsite` on macOS and `~/.config/dev.donislaw.securemywebsite` on Linux.

GitHub and Donate in the top bar of the window open a page in your browser only when you select them.

## What a report can reveal

A report keeps each address with its path, the address the response came from, the address of a redirect the check did not follow, the names on the certificate and who issued it, the hosts a Content-Security-Policy or CORS allows, cookie names and domains, software names from headers and from the page's generator tag, the addresses of the scripts, styles and forms of the page, the first five contacts in its security.txt, the certificate authorities its DNS names, what its mail records say, the mail servers its MTA-STS policy leaves out, the numbers of its DNSSEC keys and its IPv6 addresses. Together they can name internal hosts. It leaves out the part of an address after `?` or `#`, cookie values, the values of other headers and the token, unless you ask to include the token. Look through a report before you share it.

The HTML report runs no script and loads nothing when opened. Its own Content-Security-Policy blocks every request.

## Report a security problem

A security problem in the program itself goes through GitHub's private vulnerability reporting, on the [Security tab of the repository](https://github.com/donislawdev/Secure-My-Website/security/advisories/new), not a public issue. The [security policy](https://github.com/donislawdev/Secure-My-Website/blob/main/SECURITY.md) says what is in scope.

## Read the code

Secure My Website is open source under GPL-3.0. Every request it makes is in the [repository](https://github.com/donislawdev/Secure-My-Website), and you can build it yourself from the same code.
