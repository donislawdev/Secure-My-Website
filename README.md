# Secure My Website 🥜 - check the security headers and settings of your website and find out what to fix first
<p align="center">
  <b>Follow me:</b>
  &nbsp
  <a href="https://discord.gg/bDTu8HX"><img src="https://cdn.simpleicons.org/discord/5865F2" alt="Discord" height="26" align="absmiddle"></a>
  &nbsp
  <a href="https://facebook.com/donislawdev"><img src="https://cdn.simpleicons.org/facebook/0866FF" alt="Facebook" height="26" align="absmiddle"></a>
  &nbsp
  <a href="https://x.com/donislawdev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/x/FFFFFF"><img src="https://cdn.simpleicons.org/x/000000" alt="X (Twitter)" height="26" align="absmiddle"></picture></a>
  &nbsp
  <a href="https://bsky.app/profile/donislawdev.bsky.social"><img src="https://cdn.simpleicons.org/bluesky/0285FF" alt="Bluesky" height="26" align="absmiddle"></a>
  &nbsp
 <a href="https://store.steampowered.com/developer/DonislawDev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/steam/FFFFFF"><img src="https://cdn.simpleicons.org/steam/000000" alt="Steam" height="26" align="absmiddle"></picture></a>
</p>

[![CI](https://github.com/donislawdev/Secure-My-Website/actions/workflows/ci.yml/badge.svg)](https://github.com/donislawdev/Secure-My-Website/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/donislawdev/Secure-My-Website?sort=semver)](https://github.com/donislawdev/Secure-My-Website/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/donislawdev/Secure-My-Website/total)](https://github.com/donislawdev/Secure-My-Website/releases)
[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
![Platforms: Windows, macOS, Linux](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-0078D6)
![Status: early development](https://img.shields.io/badge/status-early%20development-orange)
[![Website](https://img.shields.io/badge/website-securemywebsite.donislawdev.com-e4573f)](https://securemywebsite.donislawdev.com/)

**Secure My Website** checks the security headers and settings of a website and tells you, in plain
words, what to fix first. It is a desktop app and a command line for QA engineers, web developers
and small teams. Type the address of a page. It asks for the page the way a browser does and reads
what tells browsers how to protect your visitors: HTTPS and the certificate, HSTS,
Content-Security-Policy, frame protection, cookies, CORS and sixteen more. When you turn it on, it
also looks for files that should never be public, such as a `.env` file, a `.git` folder or a debug
page. One sentence then says whether the page is in order, and up to three problems come first,
each with what to change and a value to start from.

It runs on your machine. It reaches your staging server, a site on localhost or one inside your
company network as easily as a public site, and the addresses you check go nowhere else. The one
exception is off until you turn it on: asking whether your site is on the HSTS preload list.

⭐ **If it found a header your site was missing, leave a star.** That is how the next person who
wonders whether their site sends HSTS finds out it exists.

**What it can do**

- **Tell you what to fix first** - every result opens with one sentence and up to three problems,
  the most serious first. Each one names the header and a value to start from, such as
  `Strict-Transport-Security` with `max-age=31536000`.
- **Explain every result to someone who sees it for the first time** - what it means for your
  visitors, what could go wrong and what to do. The exact directives, the certificate and the rest
  of the technical details wait one click away.
- **Twenty-seven checks** - HTTPS and the certificate, with a warning before it expires, the redirect
  from http://, HSTS, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, frame
  protection, Permissions-Policy, CORS, cross-origin isolation, outdated headers, mixed content, the
  integrity of scripts from other hosts, whether the CSP blocks what the page loads, violation
  reporting, cookies, headers that name your server software, response caching, security.txt, who
  may issue certificates for the site, whether the DNS of its domain is signed (DNSSEC), whether the
  site works over IPv6, who may send mail in the name of its domain (SPF and DMARC), and whether
  mail to it has to be encrypted (MTA-STS). When you turn them on, also whether the site is on the
  HSTS preload list, and files that should never be public, such as `/.env` and `/.git/HEAD`.
  [What each one looks at](#what-it-checks).
- **Find files left in public, when you ask** - `.env` files, Git folders, copies of the WordPress,
  Joomla or Drupal settings, keys, error logs and debug pages, at the site and in the first folder
  of each address, such as `/app/`, and folders that list their files. It keeps only what it found,
  never what is in it.
- **Check up to 20 pages in one scan** - one report, with every page counted in the same groups:
  To fix, Worth a look and In order.
- **Find the pages worth checking** - it reads the links of a page and the sitemaps of its site, or a
  sitemap, CSV or text file, and suggests a sample: the home page and one page from each section.
- **Fail a CI job only on new problems** - compare a scan with a report saved earlier, and the
  command line exits with `1` only when a warning is new. Known problems stay in the report without
  breaking the build.
- **Accept a warning you decided to keep** - with a reason and an optional last day, saved in a
  project file next to the addresses. After that day it counts again.
- **Reports to share** - one HTML page that runs no script and loads nothing, Markdown for a ticket
  or a pull request, and JSON for automation.
- **Compare two reports** - staging with production, or the site before and after a deploy, check
  by check, with every new warning marked.
- **Check an API with its token** - a Bearer token goes only to the HTTPS addresses you enter,
  never after a redirect, and stays out of saved reports unless you ask for it.
- **English and Polish** - the window speaks both and opens in the language you chose last time.
  The command line speaks English.
- **Windows, macOS and Linux** - one engine behind the window and the command line, so both give
  the same answer.
- **Offline help, no account, no telemetry** - every explanation is built in. The program connects
  only to the sites you check and to the address where their domain keeps its mail encryption
  policy, and asks the DNS servers of your computer about them, or those of the domain when an answer
  is too long for yours. Only when you turn it on, it also asks hstspreload.org about the HSTS
  preload list.

<p align="center">
  <img src=".github/media/secure-my-website.webp" width="860" alt="The Secure My Website window on Windows: example.com typed and inspected, the answer with the three problems to fix first, the HSTS check opened to show what it means and what to do, the menu that saves the report as HTML, Markdown or JSON, and the same result in Polish.">
</p>

<p align="center">
  <img src=".github/media/secure-my-website-star.gif" width="860" alt="Clicking the Star button at the top of the Secure My Website repository page: the counter goes from Star 0 to Starred 1.">
</p>

---

## Try it on example.com

`example.com` is a domain kept for examples in documentation, so anybody may look at it. In
December 2026 the command line began its answer like this:

```
secure-my-website https://example.com/
```

```
https://example.com/
▲ Important protections are missing or weak.

Start with
  1. Content-Security-Policy
     Use a Content-Security-Policy that limits scripts, for example script-src 'self' with object-src 'none' and base-uri 'none'. Try changes first as Content-Security-Policy-Report-Only and switch once nothing the page needs is reported.
  2. Strict-Transport-Security
     Send Strict-Transport-Security with max-age=31536000 (one year) on every HTTPS response. If you are unsure, start with a shorter time. Add includeSubDomains only when every subdomain works over HTTPS.
  3. Frame protection
     Use frame-ancestors in the Content-Security-Policy to name the sites that may show this page in a frame, or 'none' if no site may. Keep X-Frame-Options with the same meaning (DENY or SAMEORIGIN) for older browsers.

Checks  ▲ 4 To fix · ◆ 0 Worth a look · ✓ 2 In order · 7 Nothing to do
```

Then come the checks in their groups. Each problem says what it means for visitors before it says
what to do:

```
▲ To fix (4)
  Strict-Transport-Security
    There is no Strict-Transport-Security (HSTS). A visitor who types the address or follows an old http:// link starts unencrypted, and an attacker on the network can take over that first request.
    What to do: Send Strict-Transport-Security with max-age=31536000 (one year) on every HTTPS response. If you are unsure, start with a shorter time. Add includeSubDomains only when every subdomain works over HTTPS.
```

The answer ends with the technical details: the HTTP status, the protocol, the TLS version, the
certificate and what each check saw. The command exits with `1`, because the page has problems to
fix, so a CI job would stop here. The window shows the same answer, and both save it as a report.

---

## Download and run

Every release, with its files, is on the
[releases page](https://github.com/donislawdev/Secure-My-Website/releases). It has six archives, one
for each program and system. `secure-my-website` is the command line and `secure-my-website-desktop`
the window, and `VERSION` below stands for the version, such as `0.4.0`.

| System | Command line | Window |
|---|---|---|
| Windows 10 or 11, x64 | `secure-my-website_VERSION_windows_amd64.zip` | `secure-my-website-desktop_VERSION_windows_amd64.zip` |
| macOS 11 or newer, Apple silicon | `secure-my-website_VERSION_macos_arm64.tar.gz` | `secure-my-website-desktop_VERSION_macos_arm64.tar.gz` |
| Linux x64 with glibc 2.35 or newer, such as Ubuntu 22.04 | `secure-my-website_VERSION_linux_amd64.tar.gz` | `secure-my-website-desktop_VERSION_linux_amd64.tar.gz` |

An archive holds the program, `LICENSE`, this `README.md` and `THIRD-PARTY-NOTICES.txt`, which carries
the licence of everything built into the program. There is no folder around them, so unpack an archive
into a folder of its own. Nothing is installed, and the command line needs nothing else on any system.

- **Windows.** The programs are signed, with a timestamp, so Windows names the publisher. Run
  `secure-my-website.exe` from a terminal, or start `secure-my-website-desktop.exe`. The window uses the
  Microsoft Edge WebView2 Runtime. Windows 11 includes it, and Microsoft has installed it on nearly
  every Windows 10 device. If the window does not open, install the runtime from
  [Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/).
- **macOS.** Each program is a bundle, `secure-my-website.app` or `secure-my-website-desktop.app`,
  signed and notarised by Apple with the ticket stapled inside, and next to it is a link, so
  `./secure-my-website` still works. Keep the bundle and the link together. A copy of the program taken
  out of its bundle is refused, because the signature covers the bundle. Open
  `secure-my-website-desktop.app` to start the window, which uses the web view that comes with the
  system.
- **Linux.** The programs are not signed, and the commands below say where they came from. The window
  needs a desktop session and WebKitGTK 4.1 with GTK 3, which current desktop distributions provide. On
  Ubuntu and Debian the package is `libwebkit2gtk-4.1-0`.

**On Windows there is also an installer**, `secure-my-website-setup_VERSION_windows_amd64.msi`, with
both programs in it. It asks for administrator rights, because it installs for every account on the
machine: both programs into `C:\Program Files\Secure My Website`, the window into the Start menu as
Secure My Website, and that folder onto the system `PATH`, so `secure-my-website` works in every new
terminal and for a build agent that runs as a service. It is signed like the programs. A newer version
installs over an older one, and nothing that is running is closed: the old copy is removed at the next
restart. Uninstalling it from Settings, Apps, removes all of that and leaves the folders the window
keeps for each account: your settings in `%APPDATA%\dev.donislaw.securemywebsite` and the data of its
web view in `%LOCALAPPDATA%\dev.donislaw.securemywebsite`. A release candidate has no installer,
because Windows Installer would take its version for the release itself.

### Checking a download

The four files whose names start with `verify-` are for checking a download, and they sit together at
the end of the list. `verify-SHA256SUMS.txt` holds the SHA-256 of every archive and of the installer.
The two `.sigstore.json` files are statements signed when the release was made, and the
[GitHub CLI](https://cli.github.com/) checks them. Put the version in place of `VERSION` and the name
of your archive in place of the example one:

<!-- verify-commands -->
```
gh release verify-asset vVERSION secure-my-website-desktop_VERSION_windows_amd64.zip -R donislawdev/Secure-My-Website
gh attestation verify secure-my-website-desktop_VERSION_windows_amd64.zip -R donislawdev/Secure-My-Website --predicate-type https://spdx.dev/Document/v2.3
gh attestation verify secure-my-website-desktop_VERSION_windows_amd64.zip -R donislawdev/Secure-My-Website --predicate-type https://spdx.dev/Document/v2.3 --bundle verify-secure-my-website_VERSION.sbom.sigstore.json
gh attestation verify secure-my-website_VERSION_linux_amd64.tar.gz -R donislawdev/Secure-My-Website
gh attestation verify secure-my-website_VERSION_linux_amd64.tar.gz -R donislawdev/Secure-My-Website --bundle verify-secure-my-website_VERSION.provenance.sigstore.json
```
<!-- /verify-commands -->

- **The first** asks GitHub whether the file is one this release published. It works for every file
  of a release, because a published release here cannot change.
- **The next two** check the statement of what an archive holds, which is the bill of materials
  `verify-secure-my-website_VERSION.spdx.json`. They work for all six archives, the first through
  GitHub and the second offline, with nothing but the file next to it. Both need `--predicate-type`:
  without it `gh` asks for a statement of how the file was built, a signed archive has none, and the
  answer "no attestation found" looks like a broken release.
- **The last two** check how an archive was built: by which workflow, from which commit, on which
  runner. They work for the two Linux archives and the bill of materials, the files nothing signed. A
  Windows or macOS archive was signed after the build, on the machine that holds the key, so its bytes
  are not the bytes the build made, and its signature answers for it instead:
  `Get-AuthenticodeSignature` on Windows, and `spctl -a -vv` and `xcrun stapler validate` on the
  bundle on macOS.

[SECURITY.md](SECURITY.md#verifying-a-download) says what is signed, with which certificate, and why.

### Build it from source

You need [Rust](https://rustup.rs/), [Node.js](https://nodejs.org/) 26 and the
[Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your system. The Rust version
is pinned in `rust-toolchain.toml`, so rustup installs the right one, and every dependency is locked.

```
git clone https://github.com/donislawdev/Secure-My-Website
cd Secure-My-Website
npm ci --ignore-scripts
npm run desktop                                          # start the window from source
npm run desktop:build                                    # the window: target/debug/secure-my-website-desktop
cargo build --locked --release -p secure-my-website-cli  # the command line: target/release/secure-my-website
```

From source, `cargo run --locked -p secure-my-website-cli --` takes the place of
`secure-my-website` in every command below.

### Try it without a real site

The repository has a small local server with deliberately missing headers:

```
cargo run --locked -p header-audit --example local_fixture
```

It prints an address on your own machine. Check it in the window or the command line. It uses plain
HTTP, so HTTPS transport is To fix. Add `/redirect-loop` to the address to see a redirect that comes
back to itself, `/no-content` to see the page checks not applicable on an empty response, or
`/not-modified` to see what a `304` answer leaves open. Stop the server with Ctrl+C.

---

## Two minutes with it

### In the window

Type an address and select **Inspect**. The result opens with the answer: one sentence and, when
the page has problems, up to three of them under **Start with**. Select one to go to its check.

The checks follow in groups: **To fix**, **Worth a look** and **In order**. Results that need
nothing wait folded under **Nothing to do**. Select a check to open **What it means**, **What to
do** and **Technical details**, or select **Open all**.

**Save report** in the header of the result saves it as HTML, Markdown or JSON. **Compare with a
saved report** puts it next to an earlier report and marks every new warning.

**Add address** under the address field adds another page to the scan, up to 20, and pasting a list
with one address per line fills the fields at once. **Find pages** looks for pages in the links of a
page and the sitemaps of its site, or in a file, and suggests which to check. **Save project** and
**Open project** in the top bar keep the addresses and options of a scan for next time, and **Open
report** shows a saved JSON report without sending anything.

The language menu in the top bar switches the window between English and Polish.

### From the command line

```
# One page, the answer in the terminal
secure-my-website https://example.com/

# One problem as a text to paste into a ticket
secure-my-website https://example.com/ --bug-report framing

# A report to attach to a ticket: one HTML page with no script in it
secure-my-website https://example.com/ --html --output report.html

# Several pages in one scan, from the arguments or from a list with one address per line
secure-my-website https://example.com/ https://example.com/login
secure-my-website --url-list pages.txt

# Find the pages of a site by its links and sitemaps, and check a sample of up to 20
secure-my-website --find-pages https://example.com/

# A saved report again, offline, or two saved reports side by side
secure-my-website --report report.json
secure-my-website --report before.json --compare after.json

# Only the checks of one status, such as the ones to fix
secure-my-website https://example.com/ --status warning
```

In a terminal that shows colour, each status has its colour as well as its sign: ▲ To fix,
◆ Worth a look, ✓ In order, i Information and - Not applicable. Output that goes to a file or a pipe
has no colour codes, and neither does any output when `NO_COLOR` is set.

### In CI

Save a baseline once, from a state you accept:

```
secure-my-website --project shop.json --json --output baseline.json
```

Then let every run compare with it:

```
secure-my-website --project shop.json --baseline baseline.json
```

The job fails with `1` only when a check has a warning the baseline did not have. Warnings the
baseline already had are listed and keep `0`. A run that could not check an address ends with `3`,
so a job never passes on part of the list. [Exit codes](#exit-codes) has the whole list, and
[Projects](#projects) shows how `shop.json` is made.

---

## Why this exists

Security headers are a short list, and most of them are one line in the configuration of a server.
They are still easy to get wrong without noticing: a Content-Security-Policy that looks strict but
lets an injected script run, HSTS on the home page but not on the page a redirect lands on, a cookie
without `Secure` set by a login page nobody checks. The same goes for a file left in the published
folder: a `.env` with passwords or a `.git` folder answers anyone who asks for it by name. The
browser says nothing, and the site works either way.

Header scanners on the web answer with a grade for one public page. A grade does not say what to
send, a web page cannot reach a staging server or a site on localhost, and every address you check
goes to somebody else's server first.

Secure My Website runs where you work. It reaches what your machine reaches, explains each result in
words a newcomer understands, names the header and the value to send, and keeps a CI job green until
something actually gets worse.

---

## What it checks

Every check reads the response of the page you entered, and the redirects on the way to it. A few
checks make requests of their own: the HTTP to HTTPS redirect check asks `http://` of the same host,
security.txt asks `/.well-known/security.txt`, and Cross-origin access (CORS) asks each `https://`
address again as other sites would. HTTPS transport also tries whether the server still accepts
old TLS. Certificate issuers (CAA), signed DNS (DNSSEC) and the mail checks (SPF, DMARC and MTA-STS)
ask the DNS servers of your computer, not the site. MTA-STS also downloads the policy file of the
domain, and Access over IPv6 opens a connection to the IPv6 address of the site when your computer
has IPv6. The HSTS preload list, which you turn on for a scan,
asks hstspreload.org. Looking for exposed files, which you turn on for a scan, asks each site and the first
folder of each address for a page that does not exist and for a fixed list of files, and asks the
folders the page loads files from whether they list them. Each result says what it means, what could
go wrong and, for a problem, what to send instead.

| Check | What it looks at | To fix when |
|---|---|---|
| HTTPS transport | the connection, the TLS version, whether the server still accepts TLS 1.0 and 1.1, and the certificate with the dates it is valid from and until and the intermediate certificate that signed it | the page loads over plain HTTP, the certificate is about to expire, or the server does not send the intermediate certificate |
| HTTP to HTTPS redirect | for an https:// address, what `http://` of the same host answers, once per host | `http://` answers without moving visitors to HTTPS |
| Strict-Transport-Security (HSTS) | whether browsers keep using HTTPS for the site, and for how long. With `preload`, also whether the site meets the [HSTS preload list](https://hstspreload.org/) requirements this program can check (not the subdomains) | it is missing, has a mistake browsers ignore it for, or turns HSTS off with `max-age=0` |
| Content-Security-Policy (CSP) | whether the policy stops a script injected into the page | it is missing or empty, does not limit scripts, allows `'unsafe-inline'` without a nonce or a hash, loads scripts from anywhere, or uses the same nonce twice |
| X-Content-Type-Options | `nosniff`, and the type the response declares | there is no valid `nosniff` |
| Referrer-Policy | how much of the page address other sites see, from the header or a `<meta name="referrer">` tag in the page, which replaces it | it sends the full address to other sites (`unsafe-url`, `no-referrer-when-downgrade`) |
| Frame protection | whether other sites may show the page inside a frame | nothing stops them, or `frame-ancestors` allows any site |
| Permissions-Policy | which browser features, such as the camera, the page restricts | never, adding one is optional |
| Cross-origin access (CORS) | which other sites may read the response in a browser, and for an https:// address what it answers when another site, `null`, a look-alike name or `http://` of the same host asks, and whether another site may send it changes, such as JSON | any site, `null` or a look-alike name may read it together with cookies, or any site may send changes with them |
| Cross-origin isolation (COOP, COEP, CORP) | whether pages of other sites can reach this window or load this response | never, only the site team knows whether a page needs isolation |
| Outdated headers | security headers that browsers dropped, such as `X-XSS-Protection` and `Expect-CT` | never, they do nothing in current browsers |
| Mixed content | addresses in the HTML of an HTTPS page that load scripts, styles, frames, images or media, or send forms, over `http://` | a form sends over `http://`, or scripts, styles or frames load over it |
| Integrity of external code (SRI) | scripts and stylesheets from other hosts in the HTML of the page, with their `integrity` and `crossorigin` attributes, and `Integrity-Policy` | browsers refuse one, because it has `integrity` but no `crossorigin`, or `Integrity-Policy` blocks part of the page |
| CSP and what the page loads | the scripts and stylesheets in the HTML of the page, compared with each Content-Security-Policy as a browser would, and the hosts they come from | the CSP blocks a script or stylesheet the page loads |
| Violation reporting | where CSP, COOP, COEP and NEL ask browsers to send reports, and whether `Reporting-Endpoints` or the old `Report-To` gives each name an https address | a report name has no address, or only an address browsers ignore |
| Cookies | every cookie the responses set: `Secure`, `HttpOnly`, `SameSite`, domain and lifetime | browsers reject a cookie, a cookie can travel over plain HTTP, or scripts can read one that keeps people signed in |
| Software disclosure | headers that name the server software or its version, such as `Server` and `X-Powered-By`, and the `<meta name="generator">` tag of the page | never, a version is worth a look but proves no flaw |
| Response caching | what the browser and shared caches such as a CDN may keep | a response to a request with a token may go to other users |
| security.txt | for an https:// address, the site's `/.well-known/security.txt` (RFC 9116), once per host: contacts, the expiry date and the canonical address | the file has no contact, or its expiry date has passed |
| Certificate issuers (CAA) | for an https:// address, the CAA records in the DNS of the host or its nearest parent domain that has any (RFC 8659), once per host: which certificate authorities may issue certificates for the name, which may issue wildcard ones, and whether the one that issued the current certificate is among them | a record has a value certificate authorities cannot read, so it allows nobody |
| Signed DNS (DNSSEC) | the keys of the registered domain, such as example.com for www.example.com, and the ones the domain above it names, once per domain: whether a forged answer of the DNS can be told apart | the domain above names a key the domain does not have, so DNS servers that check signatures refuse every answer about it |
| Access over IPv6 | the IPv6 addresses in the DNS of the host, once per host and port, and, when your computer has IPv6 itself, whether the site accepts a connection there | the DNS gives an address nobody can reach from the internet |
| Mail senders (SPF) | the SPF record in the DNS of the registered domain, such as example.com for www.example.com, and the records it includes (RFC 7208), once per domain: what receivers should think of mail from a server the record does not name | any server may send, there are two records, or the record has a mistake or needs more than 10 DNS lookups, so receivers give up on it |
| Forged mail (DMARC) | the DMARC record of the same domain, or of the ending above it (RFC 9989), once per domain: what receivers should do with mail that only pretends to come from the domain, and whether it asks for reports | there are two records, or receivers cannot read the record or its policy |
| Encrypted mail (MTA-STS) | the MTA-STS record and policy file of the same domain (RFC 8461), once per domain: whether mail to it has to be encrypted, how long senders remember that, and whether the policy names every mail server | the policy leaves out a mail server, so mail does not reach it, or senders cannot use the record or the file |
| HSTS preload list | only when you turn it on, whether hstspreload.org says the site is on the list of sites browsers open only over HTTPS, even on the first visit, once per host | never, being on the list is optional |
| Exposed files | only when you turn it on, whether well-known files that should never be public can be downloaded from each site and the first folder of each address, such as `/.env`, `/.git/HEAD`, copies of the WordPress, Joomla or Drupal settings, database dumps, backup archives, error logs, debug pages and API descriptions, whether the error page shows debug mode or the server version, whether the folders the page loads files from show a list of their files, and whether the source maps of its scripts can be downloaded, without keeping what is in them | a file with passwords or keys, a database or a backup of the site, a code repository, an error log, a page with server details or a debug page can be downloaded |

**Worth a look** marks a setting that is fine for some sites and not for others, such as an HSTS
time under six months, scripts that can read a cookie, or a CORS policy that lets every site read
the response. **Information** and **Not applicable** need nothing, and wait folded under
**Nothing to do**. A result the program could not judge, such as a header sent twice with different
values, says so instead of guessing.

The weight of each problem follows the scoring of the
[Mozilla HTTP Observatory](https://developer.mozilla.org/en-US/observatory), and the advice follows
the [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
and MDN.

---

## Honest limits

This section is here on purpose. A tool that quietly does less than it seems to is worse than one
that says so.

- **One page per address, without a browser.** It does not run JavaScript, click through the site or
  sign in through a browser. A header that appears only after sign-in, or a cookie a script sets, is
  not seen. For an API, a Bearer token gets the signed-in response.
- **It reads what the site declares, not what a browser does with it.** A policy can be right on
  paper and still break the page, or be undone by the page's own code. For CORS it asks as a few
  made-up sites, so it does not find a rule that lets in some other name. Try a change in a browser
  before you rely on it.
- **Not a vulnerability scanner.** In order means the checked headers are set the way the guidance
  recommends. It says nothing about the code, the server or the data behind them. Looking for
  exposed files asks for a fixed list of well-known names and the paths you add, so it cannot tell
  you that nothing else is exposed. There is no overall score, on purpose.
- **Each page can send different headers.** An error page, a login page or a page behind another CDN
  rule may differ from the home page. Check the pages that matter, or let **Find pages** suggest them.
- **Up to 20 addresses in one scan.** It is a sample, not a crawl: **Find pages** reads the links of
  the one page you give it, not of the pages behind them.
- **No proxy.** It connects straight to the site and does not use the system proxy or `HTTPS_PROXY`.
  On a network that reaches the web only through a proxy, it can check internal sites but not
  outside ones.
- **The file formats are not frozen yet.** A later release may still change the JSON report and the
  project file, and its notes will say how.
- **The window was tried by hand on Windows.** On macOS and Linux it is built and tested
  automatically on every change.
- **Mail and DNSSEC of one domain.** These checks look at the registered domain of the site. When
  your mail uses another domain, check a site under that one. DKIM is not checked, because its
  signatures are in the messages. The program does not connect to mail servers, so it does not say
  whether they encrypt mail, only what the domain asks senders to do.
- **DNSSEC keys, not signatures.** It compares the keys the domain has with the ones the domain
  above it names. It does not find a signature that has expired.
- **IPv6 only from a computer that has it.** Without IPv6 on your computer, the check says whether
  the site has an IPv6 address, not whether it works.

---

## Only check sites you may check

Secure My Website sends the request a browser sends when somebody opens the page, and the few more
listed under [What it sends and what it keeps](#what-it-sends-and-what-it-keeps), and reads what
comes back. It does not try passwords or send attack payloads, and it looks for files that should
not be public only when you turn that on, and then for a fixed list of well-known names. Still, check your own
sites or sites you have permission to check, and send a token only to the API it belongs to.
Attackers look for the same files, so the security tools of a site may block your address for a
while when you look for them.

## Your report can name private hosts

A report keeps each address with its path, the address the response came from, the address of a
redirect the check did not follow, the names on the certificate and who issued it, the hosts a
Content-Security-Policy or CORS allows, cookie names and domains, and software names from headers.
Together they can name internal hosts. It leaves out the part of an address after `?` or `#`, cookie
values and the values of other headers. Look through a report before you share it.

---

## Questions

### How is this different from a header scanner on the web?

It runs on your machine, so it reaches staging, localhost and your company network, and the
addresses stay with you unless you turn on the question about the HSTS preload list. It checks up to 20 pages of a site in one go, explains each result and
names the header to send. And it runs in CI, where it fails only on new warnings.

### Does it need the internet?

Only to reach the sites you check and to ask your DNS servers about them, and hstspreload.org when
you turn on the HSTS preload list. The explanations are built in, in English and Polish. There is no telemetry, no update check and no account. GitHub and Donate
in the top bar open a page in your browser only when you select them.

### Does it change anything on my site?

No. It sends `GET` requests, one `HEAD` request when you turn on the HTTP/3 check, and reads one
page, `robots.txt` and the sitemaps when you ask it to find pages. Looking for exposed files sends
`GET` requests too, and never asks for anything that makes the server do heavy work, such as a
memory dump.

### Can it check a site on localhost or in my company network?

Yes, type its address. A site on plain HTTP works too, and HTTPS transport is then To fix. A token
still needs HTTPS with a certificate the system trusts.

### Why is there no score or grade?

A grade hides what matters. A page without a Content-Security-Policy and a page without a
Referrer-Policy are not one point apart. Each result says what it means instead, and the most
serious problems come first.

### My site works fine in the browser. Why does it get To fix?

A site works the same with or without these headers. They matter on the day something goes wrong:
an injected script, a visitor on a hostile Wi-Fi, a page shown inside somebody else's frame.

### Is it free? Can I use it at work?

Yes to both. It is GPL-3.0 and costs nothing. The reports you make belong to you.

---

# Reference

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No warning. With `--baseline`, no new warning. With `--compare`, the comparison finished, with or without differences. |
| `1` | At least one warning. With `--baseline`, at least one new warning. |
| `2` | The input is wrong, or a request, a file or the output failed. |
| `3` | A scan of several addresses is incomplete: at least one address has no result, and the report says why. |

Worth a look and information never change `0`, and neither does a warning that the project accepts.
`0` is not a certificate of security. It means the checks of this program found no warning. A `401`
or `403` answer is still a report, not an error. Reports go to the terminal unless you name a file,
and errors, the progress of a long scan and the line confirming a saved file go to stderr.

`secure-my-website --version` prints the version of the program and of the two file formats it
writes, the JSON report and the project file. Keep it in CI logs, so a result can be traced to the
program that made it.

## Check several addresses at once

One scan checks up to 20 addresses, one after another in the order you give them, and writes one
report. In the window, select **Add address**, or paste a list with one address per line into an
address field. While the scan runs, the window shows which address it is checking, and **Stop after
this address** records the rest as not checked. In the command line, give several addresses, or a
UTF-8 file with one address per line to `--url-list`. Blank lines and lines that start with `#` are
skipped, and the file can be up to 8 MiB.

The whole list is checked before the first request. A wrong address, an address that is on the list
twice or more than 20 addresses stop the scan with `2`, and the message names the address or the line
of the file. Two addresses that differ only after `?` or `#` count as one, because the report does
not keep that part. An address without `http://` or `https://` gets `https://`.

An address usually takes a few seconds. Each part of its check has its own limit, at most 15 seconds,
so an address whose servers do not answer can take about a minute, and several minutes more with
exposed files. When one fails, the scan goes on, the report says why that address has no result,
and the command line ends with `3`.

When at least two addresses have a result, the list of addresses is followed by **Differences
between addresses**: the checks whose result is not the same on every page, such as a header that
one page sends and another does not, with the numbers of the addresses in each group. Cookies,
response caching and CORS are not compared, because they often differ from page to page on
purpose. If nothing differs, one sentence says so.

## Find the pages to check

A site often has more pages than one scan checks. **Find pages** in the window, or `--find-pages` in
the command line, looks for them in two places:

- **The links of the page you enter**, such as the home page. A sitemap is written for search engines,
  so the login page, the basket and the account are often missing from it, and the menu of the page
  links to them. Only that one page is read, not the pages behind its links, and links that JavaScript
  adds in the browser are not seen. To find more, search again with the address of another page.
- **The sitemaps of its site**: the `Sitemap:` lines of its `robots.txt`, or `/sitemap.xml` when there
  are none, and the sitemap index files they lead to.

It asks only the same site, never sends a token, and stops after 50 sitemaps or 60 seconds. With the
address of a sitemap it lists only the pages of that sitemap, and `--sitemap` in the command line
searches the sitemaps of a site without the links of a page. A file works too: a sitemap (`.xml` or
`.xml.gz`), a CSV file or a text list, up to 50 MiB, and reading it sends nothing.

```
secure-my-website --find-pages https://example.com/ --html --output pages.html
secure-my-website --sitemap https://example.com/ --json --output pages.json
secure-my-website --pages-from pages.csv --save-url-list pages.txt
secure-my-website --url-list pages.txt
```

The suggested sample is the home page, then one page from each section of the site and each level
under it, up to 20. It is a starting point, not every kind of page the site has. A link stays in the
list but out of the sample when opening it may do something or give a file: it has a `?` in the
address, such as `/shop/?add-to-cart=12`, ends like a file, such as `.pdf`, or looks like it logs
out, unsubscribes or deletes something.

The window lists the pages it found by section with the sample selected. Filter the list, change the
selection and select **Use selected pages**. Nothing is checked until you select **Inspect**. In the
command line, `--save-url-list FILE` saves every page found instead, with the suggested pages active
and the others commented out with `#`, ready to edit and check with `--url-list`.

In a CSV file the addresses come from a column named `url` or `address`, or else from the first
column of full addresses. Save it as UTF-8: entries that are not are skipped and counted, and a
UTF-16 file, such as Excel "Unicode text", is refused with a hint. Up to 10,000 pages are kept.

## Projects

A project file keeps the addresses of a scan and its options, so the same scan runs again in the
window or in CI. It never holds the token or any result. In the window, **Save project** and
**Open project** are in the top bar, and opening a project fills the form without sending anything.
In the command line:

```
secure-my-website https://example.com/ https://example.com/login --save-project shop.json
secure-my-website --project shop.json --dry-run
secure-my-website --project shop.json --baseline baseline.json
```

`--save-project` sends nothing and never replaces a file. `--dry-run` checks the project and shows
what a scan would do. A project is a small JSON file:

```json
{
  "schemaVersion": 1,
  "addresses": [
    "https://example.com/",
    "https://example.com/search?q=shoes"
  ],
  "authentication": "none",
  "probeHttp3": false,
  "acceptedWarnings": []
}
```

A hand-written project can leave out `authentication`, `probeHttp3` and `acceptedWarnings`. Each
address is kept as it will be requested, with the part after `?`, so do not save addresses that
carry secrets. A project can be up to 1 MiB. A setting the program does not know, a setting given
twice or a wrong value stops the command line with `2` before any request, and the message names it.
When the project uses a token, add `--bearer-stdin` to run it, and in the window enter the token
again.

### Accept a warning in a project

Some warnings are deliberate, such as a staging site without HSTS. A project can accept one with a
reason and, if you like, a last day. The warning stays in every report. A run of the project does
not end with `1` because of it, and the answer at the top of a result leaves it out of the problems
to fix first and says how many warnings of the page are accepted. After the last day, counted in UTC,
it counts again.

In the window, open a warning in the result and choose **Accept warning**. Enter the reason, choose
this address or every address of the project, and pick a last day if you want one. **Save project**
keeps it. In the file, an accepted warning names the check and the explanation of the warning, as
`id` and `detailKey` in a JSON report:

```json
"acceptedWarnings": [
  {
    "check": "hsts",
    "detail": "detail.hstsMissing",
    "address": "https://staging.example.com/",
    "reason": "Staging has no HSTS by design. Production sends it.",
    "lastDay": "2027-03-31"
  }
]
```

When the same check later warns for another reason, that is another warning. `address` and `lastDay`
are optional, the reason is one line of up to 500 characters, and a project can accept up to 100
warnings. The command line ends with a summary: how many warnings are accepted, which acceptances
are past their last day, and which matched nothing, for example because the problem was fixed.

## Reports

After a scan, **Save report** in the header of the result saves it as HTML, Markdown or JSON, without
another request. In the command line, add `--html`, `--markdown` or `--json` with `--output FILE`, or
leave out `--output` to print it.

- **HTML** is one file to open in any browser, print or attach to a ticket. It follows the light or
  dark setting of the reader and prints light. It runs no script and loads nothing when opened, and
  its own Content-Security-Policy blocks every request.
- **Markdown** suits issues, pull requests and wikis. Values from the response are set as code, so
  they never turn into links.
- **JSON** is for automation and for opening the report again later.

Reports saved from the window use the language of the window. The command line writes English. A
file that already exists is never replaced. The report is written to a temporary file in the same
folder first and gets its name only when it is complete.

### Report one problem

To hand one problem to somebody who can fix it, open its row in the result and choose **Copy bug
report**. It copies a text to paste into an issue tracker that shows Markdown. In the command line,
name the check, also with a saved report:

```
secure-my-website https://example.com/ --bug-report framing
```

The text says where the problem is, what it means, what to do, what the check saw, how to see it
without this program, for example with `curl`, and how to check the fix. When several addresses have
the same problem, it is one bug report that lists them all. Read it before you share it: it names the
address, without the part after `?` like every report, and shows what the site sent. A token is never
in it. `--help` lists the names of the checks. The exit code stays the one of the scan.

### Open and compare saved reports

**Open report** in the window, or `--report FILE`, shows a saved JSON report without sending anything.
It is marked as a saved file: the program shows what was recorded, does not judge it again, and cannot
tell whether somebody edited the file.

**Compare with another report**, or `--compare SECOND`, shows what changed, check by check, and marks
every **New warning**. Two reports of one address each are compared directly, even when their
addresses differ, so staging can be compared with production. Reports of several addresses are
compared address by address.

### Compare with a baseline

A baseline is a report you saved earlier, for example from the last release. `--baseline FILE`
compares a new scan with it and ends with `1` only when a warning is new. A warning is new when the
baseline has no warning for that check with the same explanation. The baseline is read before any
request, so a missing or broken file stops the run with `2` and sends nothing. To keep the new report
as well, add `--json --output current.json`. In the window, **Compare with a saved report** does the
same after a scan.

### The JSON report

A JSON report has `schemaVersion` 3. It describes a scan: `authentication`, and `entries` with one
entry for each address in order. An entry has `address` and either `report`, with the findings and
the settings the checks read, or `failure`, with the reason the address has no result. A finding
has an `id`, a `status` and a `detailKey` such as `detail.hstsMissing`, the key of its explanation.
Ignore fields you do not know. The format is not frozen yet, see [Honest limits](#honest-limits).

## Audit an API with a Bearer token

In the window, choose **Bearer token** under **Access** and paste the token into **Access token**,
without the `Bearer ` prefix. In the command line, with the token in a file, pipe that file into the
program. This works in PowerShell, bash and zsh. In the Windows Command Prompt, write `type` instead
of `cat`:

```
cat token.txt | secure-my-website https://api.example.com/account --bearer-stdin --json
```

The token goes in one `GET` request to each address you entered, over HTTPS with a verified
certificate, and never follows a redirect, even within the same site. Several addresses can share it
only when they use the same scheme, host and port. There is no token argument or environment
variable, so the token stays out of shell history, and the command line refuses to read it from a
terminal. The window clears the field when the scan starts and keeps the token only in memory, for
that scan.

Saved reports leave the token out. To include it as plain text in one file, tick the box for it just
before saving, or add `--include-token`. A `200` answer does not prove that the server accepted the
token, and the token is never decoded, checked or refreshed.

## What it sends and what it keeps

- `GET` requests to the addresses you enter. Of the response bodies, only the HTML of the final page
  is read, at most 2 MB and within the time limit, for a Content-Security-Policy in a `<meta>` tag
  and for the addresses and nonce attributes of the scripts, styles, images, frames and forms it
  uses. Its scripts never
  run and nothing it links to is loaded. The report keeps counts and the first few addresses of
  insecure or unchecked resources, without query strings, and nothing else from the page. A page
  sent compressed is not read, and the report says so. Without a token it
  follows up to five redirects within the same site, or from `http://` to `https://` on the same
  host. Redirects to another host, or from HTTPS back to HTTP, are reported, not followed.
- For an `https://` address, one `GET` of `http://` of the same host (port 80, path `/`), once per
  host in a scan and never with a token. It follows redirects on that host only, to `https://` on
  port 443 or to the address you entered. This request is not encrypted, so others on the network
  can see the host name and the answer. Query strings and user names in the addresses on the way
  are not saved.
- For an `https://` address, one `GET` of `/.well-known/security.txt` on the same site, once per
  host in a scan and never with a token. It follows redirects within that site only and reads at
  most 32 KB. The report keeps the first five contacts and the expiry date from the file, nothing
  else.
- For an `https://` address, it opens one or two connections to the site that offer only TLS 1.1 and
  TLS 1.0, once per host in a scan, to see whether the server still accepts these old versions. Each
  one is closed after the first answer of the server. It carries the name of the host, like every
  connection to a site, and no request, token or cookies.
- For an `https://` address, it asks the DNS servers this computer is set to use for the CAA records
  of the host and of each domain above it, such as `www.example.com`, `example.com` and `com`, once
  per host in a scan. The questions are not encrypted, like most DNS questions. Nothing is asked
  about an IP address or a name that only works inside a network, such as `localhost` or one that
  ends in `.local` or `.internal`. The report keeps the names of the certificate authorities and
  leaves out the rest of the records, such as the number of an account.
- It asks the same DNS servers for the SPF and DMARC records of the registered domain of each
  address, such as `example.com` for `www.example.com`: the TXT records of the domain, of
  `_dmarc.example.com` and `_dmarc.com`, and of the names its SPF record includes, once per domain in
  a scan. Nothing is asked about an IP address or a name that only works inside a network. The
  report keeps what the records say about mail from other servers and the part that is broken, not
  the servers and the report addresses they name.
- It asks the DNS servers this computer is set to use for the mail servers of the same domain, for
  its MTA-STS record at `_mta-sts.example.com` and for the TXT record at `_smtp._tls.example.com`,
  once per domain in a scan. When the domain has an MTA-STS record, it sends one `GET` of
  `/.well-known/mta-sts.txt` on the `mta-sts` name of the domain, such as `mta-sts.example.com`, the
  address every mail server gets the policy from. It carries no token, follows no redirects and reads
  at most 64 KB. The report keeps the mode, the lifetime and up to five mail servers the policy leaves
  out. The program never connects to a mail server.
- It asks the DNS servers this computer is set to use for the DNSSEC keys of the same domain and for
  the ones the domain above it names, once per domain in a scan. The report keeps the numbers of the
  keys.
- It asks the DNS servers this computer is set to use for the IPv6 addresses of each host, once per
  host and port in a scan. If this computer has a public IPv6 address itself, it opens a connection to
  one of them and closes it without sending anything, and tries a second one when the first does not
  accept it. The report keeps up to five addresses.
- When the DNS servers this computer is set to use cannot give a long answer whole, as many home
  routers cannot, it asks up to three DNS servers of the domain itself the same question. Every DNS
  server gets the answer from them. Only public addresses are asked.
- For an `https://` address, up to four more `GET` requests of the address the check ended on, each
  naming another site in the `Origin` header: `https://secure-my-website.invalid`, `null`, the host
  name followed by `.secure-my-website.invalid`, and `http://` of the same host. They carry no token
  or cookies and follow no redirects, and only the CORS headers of the answers are read. When the
  first one may read the response, or the site answers 429 (too many requests), the others are not
  sent.
- After those, one `OPTIONS` request, the question a browser asks before it lets a page of another
  site send something a form cannot, such as JSON. It asks as `https://secure-my-website.invalid`,
  carries no token, cookies or data, follows no redirects and changes nothing on the site. It is not
  sent after a 429 answer.
- No cookies, no JavaScript, no retries and no proxy. Certificates are always verified, and there is
  no switch to turn that off.
- One `HEAD` request to `/` over HTTP/3, without a token, only when you turn on the HTTP/3 check.
- Only when you turn on the HSTS preload list, with `--preload-list` or the box in the window, one
  `GET` to `https://hstspreload.org` for each public host of a scan, without a token. It names the
  host, never the rest of the address, so the service learns which sites you check. A project file
  never turns it on.
- Only when you turn on looking for exposed files, one `GET` for a page that does not exist, then
  one for each file of a fixed list, such as `/.env`, `/.git/HEAD`, `/wp-config.php~` and `/backup.sql`, once for
  each site the scan ends on, then the same in the first folder of each address, such as `/app/`,
  in at most 3 folders of a site, never with a token or cookies. `--dry-run --exposed-files`
  prints the list. It follows no redirects and reads at most 8 KB of each answer to compare it with what
  that page or file looks like, unpacking the start of a `.gz` file, then drops it. For Spring Boot it asks for the list of endpoints,
  never for the memory dump itself. The report keeps only which files could be downloaded and which
  debug page or server the error page is, never what is in them. It asks for one at a time, and for
  up to four at once when the site answers slowly. After a 429 answer or a request that gets no
  answer, it asks for no more. A project file never turns it on. With
  `--exposed-files-from FILE`, or **Add paths from a file** in the window, it also asks each site
  for up to 100 paths of your own after the list, never in a folder. Last, one `GET` for each of at
  most 5 folders each page loads files from, such as `/assets/js/`, to see whether it shows a list
  of its files. The report keeps the folder, never the names on the list. Then one `GET` for the
  source map of each of at most 5 scripts the page loads from its site, such as
  `/assets/app.js.map` for `/assets/app.js`. The report keeps the path of the map and whether it
  could be downloaded, never what is in it.
- One page, `robots.txt` and the sitemaps of the same site, without a token, only when you ask it to
  find pages. The links of that page are listed, not opened.
- No telemetry, no update check, no account and no scan history.
- Files only when you save a report, a project or a list of addresses, plus a small `settings.json`
  with the language you chose in the window. It lives in the settings folder of the app:
  `%APPDATA%\dev.donislaw.securemywebsite` on Windows,
  `~/Library/Application Support/dev.donislaw.securemywebsite` on macOS and
  `~/.config/dev.donislaw.securemywebsite` on Linux.

## How it is built

A Rust workspace, with the window in React and TypeScript on [Tauri](https://tauri.app/) 2. One
engine sends the requests, runs the checks and writes every report, so the window and the command
line cannot disagree.

| Part | What it does |
|---|---|
| `crates/header-audit/` | The engine: requests, checks, the JSON format, the HTML and Markdown reports, terminal text and the texts in both languages |
| `apps/cli/` | The command line: options, output and exit codes |
| `apps/desktop/` | The window: a Tauri backend and a React interface |
| `resources/` | The English texts and their Polish translation, colours, sizes and the stylesheet of HTML reports |
| `src/` | The core models of headers and responses and the HSTS parser, with no dependencies |
| `crates/process-supervisor/` | Process supervision kept for checks that will drive a browser |

## Development checks

Every pull request runs these on Windows, Linux and macOS:

```
npm run format:check
npm run lint
npm run build:ui
npm run test:ui
cargo fmt --all --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --lib --bins -- -D clippy::unwrap_used -D clippy::panic -D clippy::exit
npm run desktop:build
```

`main` takes changes only from a pull request whose checks passed. A merge does not wait for two of
them, and a release waits for both: the run on macOS, because GitHub often has no machine free for
it, and CodeQL. Besides the ones above, Semgrep and CodeQL look for code that is known to be
dangerous, two more checks refuse a dependency with a known vulnerability, and the workflows, the
release scripts and the spelling have linters of their own. Every week the dependencies already in
use are asked about again, because a vulnerability is often found long after the package was added.
The files under `.github/workflows/` say what each check does and what makes it fail.

The window has a hidden catalogue of every control in every state, with long translations and
extreme values. Start the built window with `--component-catalog`. A test fails on a colour, a size
or a time written in a view instead of taken from `resources/tokens.css` and `resources/palette.css`,
and another checks the contrast of the palette. The tests of requests use local HTTP and HTTPS
servers with certificates only the tests trust, so they change nothing on the machine.

---

## Contributing

Found a site where a result is wrong or unclear? Open an issue with the address, or with the response
headers if the site is private, and what you expected. An explanation that confused you is worth an
issue too: every text is written for somebody who sees it for the first time.

Security problems in the program itself go through GitHub's private vulnerability reporting, on the
[Security tab](https://github.com/donislawdev/Secure-My-Website/security/advisories/new), not a
public issue. [SECURITY.md](SECURITY.md) says what is in scope. Behaviour in this repository is
covered by the [code of conduct](CODE_OF_CONDUCT.md).

---

## Licence

GPL-3.0-only, see [LICENSE](LICENSE). The licences of the libraries built into the programs are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The peanut icon is original artwork drawn for this
project and is licensed like the rest of the repository.

Free, no account, no telemetry.

Secure My Website is built with an AI-assisted workflow.

---

<sub>Keywords: security headers checker · HTTP security headers scanner · CSP checker ·
Content-Security-Policy test · HSTS check · CORS checker · cookie security check · Referrer-Policy ·
X-Frame-Options · clickjacking protection · website security audit · security headers in CI ·
OWASP secure headers · desktop security headers checker</sub>
