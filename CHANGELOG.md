# Changelog

Notable changes to Secure My Website, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Three new checks, twenty-seven in all: whether mail to the domain has to be encrypted, whether its
DNS is signed and whether the site works over IPv6. The CORS check now also asks whether other sites
may send changes to yours. Several checks look further than before: old versions of TLS, a missing
intermediate certificate, session cookies that scripts can read and a CSP nonce used twice.

### Breaking changes

- Reports saved by 0.4.0 or earlier do not open in this version, in the window or with `--report`,
  `--compare` and `--baseline`, because they have no results for the new checks. If you use
  `--baseline` in CI, save a new report with this version first, or the command ends with `2`.
- The new checks and the new results of the old ones can add warnings to a scan of a site that did not
  change, so a CI job that ended with `0` may now end with `1`. Fix them, accept them in the project
  file, or save a new baseline.
- For an `https://` address, the program now also sends one `OPTIONS` request and opens one or two
  connections that offer only old versions of TLS. For every address it also contacts the `mta-sts`
  name of the domain, such as `mta-sts.example.com`, when its DNS has an MTA-STS record, tries a
  connection over IPv6 when your computer has it, and asks the DNS servers of the domain itself when
  an answer is too long for the ones your computer uses. Allow these if a firewall limits what the
  program may reach.
- In the JSON report, a page with several policies no longer gets `detail.cspMultiple`, but the result
  of all of them together.

### Added

- **Copy bug report** in the window and `--bug-report CHECK` in the command line write one problem as a
  text to paste into a ticket: where it is, what it means, what to do, what the check saw, how to see
  it without this program and how to check the fix. The same problem at several addresses is one bug
  report.
- Encrypted mail (MTA-STS), a new check: whether the domain of the site tells other mail servers to
  deliver mail to it only encrypted. It tells you when the policy leaves out one of your mail servers,
  which then gets no mail from senders that follow it, when senders cannot use the record or the file,
  and when the policy is still in test mode.
- Signed DNS (DNSSEC), a new check: whether forged DNS answers about the domain can be told apart. It
  tells you when the domain above yours names a key you do not have. Your site then does not open for
  people whose DNS servers check signatures.
- Access over IPv6, a new check: whether the site has an IPv6 address and, when your computer has IPv6
  itself, whether the site accepts connections there. It tells you when the address is one nobody can
  reach from the internet, which can make the site open slowly.
- **Find pages** also lists the pages that the page you enter links to, such as the login page, which
  sitemaps often leave out. A site without a sitemap can be searched now too. Links that may do
  something when opened, such as logging out or adding to a basket, are listed and not suggested. In
  the command line, use `--find-pages ADDRESS`. `--sitemap` still searches the sitemaps alone.
- Cross-origin access (CORS) now asks the question a browser asks before a page of another site sends
  something a form cannot, such as JSON or a `DELETE` request. It tells you when any site may do that,
  and warns when it may do it with the visitor's cookies.
- HTTPS transport tells you when the server still accepts TLS 1.0 or 1.1, and warns when it does not
  send the intermediate certificate. Your browser may open such a site, while Firefox, Android phones
  and programs such as curl refuse it. The details now name who issued the certificate.
- Certificate issuers (CAA) tells you when the records leave out the authority that issued the
  certificate you use now, which would stop the next renewal.
- Cookies warns when scripts can read a cookie that keeps people signed in, such as `PHPSESSID` or
  `JSESSIONID`, and knows the `__Http-` and `__Host-Http-` prefixes.
- Content-Security-Policy (CSP) warns when the site sends the same nonce more than once, and tells you
  when a policy that trusts scripts by a nonce has no `base-uri`.
- Signed DNS (DNSSEC) tells you when the key uses an old algorithm that more and more DNS servers
  skip.
- When the site redirects to another address, the message names it. In the window, one button puts it
  in the form.

### Changed

- A page with several Content-Security-Policy headers gets one result for all of them together, the
  way browsers apply them. Before, the program only said that there was more than one.
- When `http://` of the site answers with an error, such as 403, the redirect check says so instead of
  warning that visitors are not moved to HTTPS. Some sites refuse programs and redirect browsers.
- When the page answers with an error, the message says which one.
- When the program and the server cannot agree on a secure connection, the message says what may be
  wrong and what to turn on.
- While it scans, the window and the command line name the new steps, and the notes in the form say
  how long an address takes when its servers do not answer.
- A scan takes less time. The questions about the domain and its IPv6 address run while the program
  asks the site, and the requests for exposed files share one connection when the site has HTTP/2. A
  site that answers slowly is asked for up to four files at once, so a scan of it no longer runs out
  of time in the middle of the list.
- The programs for macOS are about a third smaller.
- The command line writes the result of a scan of many addresses faster, and filtering thousands of
  found pages in the window takes less time.

### Fixed

- A page with a Content-Security-Policy of thousands of sources and many scripts no longer keeps a
  scan busy for long. One such page took over 20 seconds, now it takes about one.
- If the program makes a mistake on one address, only that address has no result, and the report says
  so. Before, the results of every address in the scan were lost.
- **Stop** ends a search for pages at once, also when the site does not answer. A page that does not
  answer is given up after 15 seconds instead of 60.
- The mail and DNS checks no longer say that the DNS servers did not answer when a home router cuts
  long answers, which domains with many records often have.
- After a site answers 429 (too many requests), the CORS check sends nothing more, also when that
  answer lets the asking site in.
- When a sitemap breaks off in the middle, the search keeps the pages it read and says that the rest
  are missing. Before, it either said nothing or threw those pages away.

## [0.4.0] - 2026-12-23

Four new checks, twenty-four in all. Three of them ask the DNS servers your computer uses who may
issue certificates for the site and who may send mail in its name, and one, which you turn on for a
scan, asks whether browsers already know the site as HTTPS only.

### Breaking changes

- Reports saved by 0.3.0 or earlier do not open in this version, in the window or with `--report`,
  `--compare` and `--baseline`, because they have no results for the new checks. If you use
  `--baseline` in CI, save a new report with this version first, or the command ends with `2`.
- The mail checks can add warnings to a scan of a site that did not change, so a CI job that ended
  with `0` may now end with `1`. Fix them, accept them in the project file, or save a new baseline.
- In the JSON report, the folders asked for a list of their files are now in
  `settings.exposedFiles.listings.paths` instead of `folders`, and the results `listing` and
  `notListing` are now `found` and `notFound`, the same as for source maps.

### Added

- Mail senders (SPF), a new check: the program asks the DNS servers your computer uses which servers
  may send mail for the domain of the site, and follows the records of other companies it includes.
  It tells you when anyone may send, when there are two records, and when a mistake or more than 10
  DNS lookups make receivers give up on the record, and names the part to correct.
- Forged mail (DMARC), a new check: what the domain asks receivers to do with mail that only
  pretends to come from it. It tells you when there is no record, when nobody can read it, and when
  its policy is `none`, in test mode or leaves the subdomains without protection.
- HSTS preload list, a new check you turn on for a scan, in the window or with `--preload-list`: the
  program asks hstspreload.org whether each site is on the list of sites browsers open only over
  HTTPS, even on the first visit. It tells you when a site on the list may be removed from it, and
  when the header asks for `preload` but nobody submitted the site. The service learns the names of
  the hosts, so it is off by default and a project never turns it on.
- Certificate issuers (CAA), a new check: for an https:// address, the program asks the DNS servers
  your computer uses which certificate authorities may issue certificates for the site, once per
  host in a scan. It tells you when anyone may, when nobody may, and when a record has a value that
  certificate authorities cannot read, such as an address with https://, which can stop your next
  certificate. IP addresses and names used only inside a network are not asked about.
- Exposed files also asks whether the source maps of the scripts a page loads can be downloaded,
  such as `/assets/app.js.map` next to `/assets/app.js`, for up to 5 scripts of each page. A map
  shows the source code the script was built from, so one that can be downloaded is marked to look
  at. The report keeps the path of the map and whether it could be downloaded, never what is in it.
- Exposed files also asks for the description of an API where FastAPI, ASP.NET Core, Swashbuckle,
  springdoc and Springfox publish it by default, such as `/openapi.json` and `/v3/api-docs`, and
  for `/swagger.json`. An OpenAPI or Swagger file that can be downloaded is marked to look at,
  because it lists every operation of the API.

### Fixed

- The desktop app now shows what a check covers and what it leaves out for six more checks, as the
  reports already did: the HTTP to HTTPS redirect, mixed content, external code, CSP and what the
  page loads, violation reporting and security.txt.
- When port 80 closes the connection without an answer, the desktop app no longer calls the state
  of the redirect undetermined.
- When a page loads its files from one folder, the command line no longer says "Asking 1 folders".
- A token piped from Windows PowerShell 5.1 is no longer refused when the console uses UTF-8. The
  README and the website now show a command for `--bearer-stdin` that works in PowerShell too.
- When a file is not a report this version can open, the message says what to do next, also for a
  report that Windows PowerShell 5.1 saved with `>`, which is not the text the program printed.
- A contact in security.txt is no longer shown when it holds invisible characters that make the text
  after them read backwards. A site could use them to make one address look like another.
- `--sitemap` checks the address before it shows it, so an address with hidden characters in it can
  no longer change what your terminal displays.
- An address whose host cannot exist, such as `https://shop..example/`, is refused at once with a
  message about the address, instead of a failed connection.

## [0.3.0] - 2026-12-16

Seven new checks, twenty in all. The program now also reads the HTML of the page, without running
anything, and can look for files that should never be public when you turn that on for a scan.

### Added

- HTTP to HTTPS redirect: for an https:// address, the program also opens http:// of the same
  host, once per host in a scan, and tells you whether visitors who type the address without
  https:// are moved straight to HTTPS on the same host. It follows redirects on that host only and
  shows where any other redirect would lead without requesting it. Nothing answering on port 80 is
  fine, and so is a connection closed there without an answer.
- security.txt reads the site's `/.well-known/security.txt` (RFC 9116) once per host and tells you
  when it is missing, has no contact, has no valid expiry date, or has expired.
- Violation reporting tells you when CSP, COOP, COEP or NEL ask browsers to send reports to a name
  that has no address, or only an address browsers ignore, so the reports never arrive. It also
  points out `report-uri` over http:// and the old `Report-To` header.
- CSP and what the page loads tells you whether your Content-Security-Policy blocks scripts or
  stylesheets in the HTML of the page, and whether a Content-Security-Policy-Report-Only policy
  would block them once you enforce it. It follows nonces, 'strict-dynamic' and policies in
  `<meta>` tags, and lists the hosts the scripts and stylesheets come from, to help you write a
  policy. When the answer depends on a hash it cannot compute, it says so instead of guessing.
- Mixed content finds forms that send over http:// and scripts, styles, frames, images or media
  loaded over it on an HTTPS page, and takes a CSP upgrade-insecure-requests into account. The
  technical details name the first addresses found, without query strings.
- Integrity of external code (SRI) finds scripts and stylesheets from other hosts without an
  integrity value, and ones that browsers refuse because they have integrity but no crossorigin.
  It also reads `Integrity-Policy` and `Integrity-Policy-Report-Only` and tells you when they
  block, or would block, scripts or stylesheets of the page. The technical details name the first
  addresses found, without query strings.
- Exposed files, which you turn on for a scan: in the window under Exposed files, or with
  `--exposed-files`. It asks each site and the first folder of each address for well-known files
  that should never be public, such as `/.env`, `/.git/HEAD`, CMS settings, database dumps,
  backups and error logs, and says which can be downloaded. It also tells you when a page that does
  not exist shows debug mode or the server version. It keeps only what it found, never the
  contents, and is never saved in a project. Use it only on sites you may test.
- Exposed files can also ask for paths of your own, one per line in a text file: in the window
  with Add paths from a file, or with `--exposed-files-from FILE`. Up to 100 paths, each asked once
  for each site after the list. A path counts when the site sends it and the answer differs from a
  page that does not exist, so open it to see what it is.
- Exposed files also asks up to five folders each page loads files from, such as `/assets/js/`,
  whether they show a list of their files. A folder that does is Worth a look, because anyone can
  open each file on the list, including copies no page links to. The report keeps the folder, never
  the names on the list.
- Cross-origin access (CORS) now also asks each https:// address as other sites: an unrelated
  site, `null`, a name that only starts with your host, and `http://` of the same host. It tells
  you when the site copies any `Origin` back, lets in a look-alike name or its own `http://`
  address, and whether it allows cookies with that. Up to four requests per address, without a
  token or cookies, and the technical details show each answer.
- HTTPS transport now tells you when the site's certificate is close to its expiry date. It says
  Worth a look once automatic renewal should already have replaced the certificate, and To fix when
  only days or hours are left. The limits depend on how long the certificate was issued for, so
  short-lived certificates do not trigger false alarms. The technical details also show the date
  the certificate is valid from.
- When the HSTS header asks for preload, the HSTS check now tells you whether the site meets the
  HSTS preload list requirements it can check: the header itself, a redirect from http:// straight
  to HTTPS on the same host, and the same header on an HTTPS redirect before the page. It also says
  that the subdomains, which the list requires too, are not checked.
- A scan of several addresses now shows Differences between addresses: the checks whose result is
  not the same on every checked page, for example a header that one page sends and another does
  not. It appears in the window, in the command line and in HTML and Markdown reports. Cookies,
  response caching and CORS are not compared, because they often differ from page to page on
  purpose.
- While a scan runs, the window shows the address it is checking, what that address is waiting
  for, such as the page and its redirects or exposed files with 34 of 72 requests sent, and how
  long the scan has run. The command line prints a line when it starts looking for exposed files.

### Changed

- A Content-Security-Policy set in a `<meta>` tag of the page now counts. Before, such a page was
  told it had no CSP. The program reads the HTML of the final page, at most 2 MB, without running
  anything, and the technical details say how much of the page was checked.
- Referrer-Policy now also reads a `<meta name="referrer">` tag in the page, which browsers use
  instead of the header, so a page that sets its policy there no longer counts as having none.
- Software disclosure now also reads the `<meta name="generator">` tag of the page, such as
  "WordPress 6.1".
- The note under the form and About now say which requests a scan sends and how long they can
  take. Before, the window said one request of at most 15 seconds, while an address can take about
  a minute, and several minutes with exposed files.

### Fixed

- The spinner keeps turning when Windows, macOS or Linux is set to show fewer animations. Before,
  it stopped after one turn, so a long scan looked as if the window had frozen.

## [0.2.0] - 2026-12-09

The first release, so there is no earlier version to compare it with. What the program does, how to
run it and what it does not do yet are in the
[README](https://github.com/donislawdev/Secure-My-Website#readme) and on
[securemywebsite.donislawdev.com](https://securemywebsite.donislawdev.com/).

Later releases list here what changed since the one before.

[Unreleased]: https://github.com/donislawdev/Secure-My-Website/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/donislawdev/Secure-My-Website/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/donislawdev/Secure-My-Website/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/donislawdev/Secure-My-Website/releases/tag/v0.2.0
