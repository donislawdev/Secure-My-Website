# Security policy

## Supported versions

Secure My Website is in early development, with one line of development. Security fixes are made on
`main` and ship in the next release. The supported versions are the **latest release** and `main`.
There are no backports and no long-term line, so the way to a security fix is always the newest
release. Please check that a problem still happens on the latest release, or on `main` if you build
from source, before you report it.

Before 1.0 a release may still change the JSON report and the project file, and its notes in
[CHANGELOG.md](CHANGELOG.md) say how.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.** A public report tells everybody about
the flaw before there is anything to update to.

Use GitHub's private vulnerability reporting: open the
[Security tab](https://github.com/donislawdev/Secure-My-Website/security/advisories/new) of this
repository and choose **Report a vulnerability**. The report stays private until a fix is available.

Please include:

- what `secure-my-website --version` prints, all three lines, and your operating system,
- whether you used the window (`secure-my-website-desktop`) or the command line
  (`secure-my-website`),
- the smallest steps to reproduce, ideally one command line, one file, or the response headers of a
  local server,
- the impact you believe it has.

This is a one-person project. Reports are read and answered, but an answer may take days rather than
hours. Once a fix is ready it ships on `main` and in the next release, and the advisory is published
crediting the reporter unless you prefer to stay anonymous.

## What this tool does, and what that means for scope

**Secure My Website sends requests to the addresses you give it and reads the headers that come
back. That is the product, not a vulnerability.** What is in scope is the tool sending something it
says it never sends, sending it somewhere you did not point it, keeping more than it says, or being
made to do more by a response or a file.

These are the promises the project makes.

**It connects only where you point it.** It sends a `GET` request to each address you enter and
follows up to five redirects within the same site, or from `http://` to `https://` on the same host.
It sends one `HEAD` request to `/` over HTTP/3 only when you turn that check on, and reads one page,
`robots.txt` and the sitemaps of the same site only when you ask it to find pages. For an `https://`
address it also asks the DNS servers this computer is set to use which certificate authorities may
issue certificates for the host, and it asks the site which other sites may read its answers, with
up to four more `GET` requests and one `OPTIONS` request, none with a token. One or two connections
to the site offer only old versions of TLS and carry no request. For every address it
asks the same DNS servers about the mail servers and mail records of its domain, the DNSSEC keys of
the domain and the IPv6 addresses of the host. When those servers cannot give a long answer whole, it
asks the DNS servers of the domain itself. When the domain has an MTA-STS record, it downloads
the policy from `https://mta-sts.` followed by the domain, and when this computer has IPv6, it opens
a connection to an IPv6 address of the host and closes it without sending anything. It asks
`https://hstspreload.org` whether a host is on the HSTS preload list only when
you turn that on for a scan, and sends it only the name of the host. There is no telemetry, no update check and no account. The GitHub
and Donate buttons in the window hand your browser one of two fixed addresses,
`https://github.com/donislawdev/Secure-My-Website` or `https://donislawdev.com/support/`, when you
select one. The browser makes that connection, not the tool.

**Certificates are always verified.** There is no switch that turns verification off, in the window
or in the command line.

**A token goes only where you sent it.** A Bearer token goes in one `GET` request to each address
you entered, over HTTPS with a certificate the system trusts, and only when every address has the
same scheme, host and port. It never follows a redirect, even within the same site. There is no
token argument or environment variable, the command line refuses to read the token from a terminal,
and the window keeps it in memory for one scan. A saved report leaves it out unless you tick the box
for it just before saving, or add `--include-token`, and then it is in that one file only. Tests in
`crates/header-audit` hold this, among them `a_token_goes_only_to_https_addresses_of_one_origin`,
`bearer_stops_every_redirect_including_same_origin_and_invalid_locations`,
`bearer_is_not_sent_when_the_tls_certificate_is_untrusted` and
`bearer_reaches_only_the_requested_tls_endpoint_and_never_the_report`.

**Reports never run anything.** An HTML report holds no script and loads nothing. Its own
Content-Security-Policy, `default-src 'none'`, blocks every request when the file is opened, and
every value from a response is escaped. In a Markdown report values from the response are set as
code, so they never turn into links. Opening a saved JSON report sends nothing, and the program does
not judge it again.

**The window loads only its own files.** Its Content-Security-Policy allows scripts and styles from
the program itself and connections only to the program's own backend, and it blocks frames, plugins
and form submissions.

**It writes only where you say.** A report, a project or a list of addresses is written only to the
path you name, first to a temporary file in the same folder, and gets its name only when it is
complete. The command line never replaces an existing file. In the window the system's save dialog
asks before a file is replaced, and the file is then replaced whole or left alone. Besides that, the
window keeps the language you chose in a small `settings.json` in the settings folder of the app,
and the web view the window is drawn with keeps a data folder of its own. The README names both
folders.

**It asks for no administrator rights.** The programs carry no request for them, and the tool does
not raise its own privileges.

**The engine has no unsafe code.** `crates/header-audit` and the core models in `src/` forbid
`unsafe` code, so it does not compile there.

### In scope

- A way to make the tool send a request to a host you did not enter, beyond the redirects, the
  HTTP/3 check and the search for pages described above.
- A way to make a token reach anything other than the addresses you entered, or a saved report
  without your choice.
- A way to make it skip certificate verification.
- A response, a saved report, a project, a sitemap, a CSV file or a list of addresses that makes the
  tool run code, write outside the path you named, crash, hang or use unbounded memory.
- An HTML or Markdown report that runs a script, loads anything or turns a value from a response
  into a link when it is opened.
- A way to make the window load a page from the web or run a script that did not ship with it.
- A connection the tool opens on its own, such as telemetry or an update check.

### Not in scope

- **Sending requests to the sites you enter.** That is the product.
- **A wrong result about a site's headers.** That is a bug, and an important one, but not a
  vulnerability in this program. Please use the **Wrong result** issue form, and say so there when
  the wrong result could make somebody believe a dangerous setting is safe.
- **What a report contains by design.** A report keeps each address with its path, the names on the
  certificate, the hosts a policy allows, cookie names and software names, so it can name internal
  hosts. Read it before you share it. A token in a report you saved with the token box ticked is
  there because you asked for it.
- **A site that sends different headers to different clients.** The tool reports what it received.
- **Checking sites you are not allowed to check.** That is a legal question rather than a flaw in
  this code. The README asks you to check only your own sites or sites you may check.
- **A problem in the web view or in a dependency that the tool does not reach.** Please report
  problems in WebView2, WebKit or WebKitGTK to their makers.

## Verifying a download

A release is made in four steps, and nothing is published until a person reads the draft and
publishes it. A workflow builds the programs from the tag on runners GitHub hosts, runs them, and
signs a statement of how they were built. The programs are then signed on the machines that hold the
keys: the Windows ones with a cryptographic card that cannot give its key away, and the macOS ones on
a Mac, where Apple notarises them. A second workflow fetches the signed archives back from the draft
and signs a statement of what they hold. When the release is published, a third downloads it the way
a person would and checks every one of the things below.

**What is signed.**

- **Windows.** `secure-my-website.exe` and `secure-my-website-desktop.exe` carry an Authenticode
  signature with an RFC 3161 timestamp, so the signature stays valid after the certificate expires.
  The certificate is issued by Certum. The installer, `secure-my-website-setup_VERSION_windows_amd64.msi`,
  is built from the signed programs on the same machine and signed with the same certificate, in the
  name of Secure My Website, which Windows shows when it asks whether to let the installer make
  changes.
- **macOS.** `secure-my-website.app` and `secure-my-website-desktop.app` are signed with an Apple
  Developer ID Application certificate, with the hardened runtime and a timestamp, and notarised by
  Apple. The ticket is stapled into the bundle, so macOS checks it without asking the network.
- **Linux.** The programs are not signed. The statement of how they were built answers for them.

The SHA-256 fingerprints of both certificates are pinned in `.github/release/codesign.toml`. The
signing script refuses a file signed by any other certificate, and so does the check of the published
release. To compare a file with the pin yourself, in PowerShell 7
`(Get-AuthenticodeSignature .\secure-my-website.exe).SignerCertificate.GetCertHashString('SHA256')`,
and on macOS `codesign -d --extract-certificates secure-my-website.app` followed by
`shasum -a 256 codesign0`.

**What every release carries for checking.** The four files whose names start with `verify-`:
`verify-SHA256SUMS.txt` with the SHA-256 of every archive and of the installer, the bill of materials
in SPDX (`.spdx.json`), the statement of how the unsigned build was made
(`.provenance.sigstore.json`), and the statement of what the signed archives hold
(`.sbom.sigstore.json`). The two statements are Sigstore bundles, so they can be checked offline.

**How to check.** The commands are under [Checking a download](README.md#checking-a-download) in the
README, each release page repeats them for its version, and the check of the published release runs
them word for word. The statement of how a build was made describes only the files nothing signed,
the Linux archives and the bill of materials, because signing changes the bytes of the others. That is
why the commands for a signed archive ask for the bill of materials with `--predicate-type`.

**A release is never replaced.** Releases in this repository are immutable, so a published file cannot
change and a release cannot be given a new file. A broken release is marked as a pre-release, which
takes it off the latest-release link, with a sentence at the top of its notes, and the fix comes in a
new release. The program is GPL-3.0-only, so the code that produced a release is the code at its tag.

## Dependencies and automation

`Cargo.lock` and `package-lock.json` are tracked, so the same commit builds from the same
dependencies, and `rust-toolchain.toml` pins the Rust version. The checks in `.github/workflows`
start from a read-only token and use no secret, so a pull request from a fork gets the same checks as
one from the owner. `deny.toml` lists the licences the programs may carry, and CI checks every crate
against it.

`main` takes changes only from a pull request, the owner's included. It is not merged while a test
fails on Windows or Linux, while Semgrep reports dangerous code, or while it adds a dependency with a
known vulnerability. CodeQL looks for dangerous code as well and reports what it finds, but a merge
does not wait for it. The dependencies already in use are asked about every week, in the OSV database
and in the RustSec one, except the packages of Semgrep, which runs only in CI and is no part of the
programs. A new version of a dependency is proposed once it has been out for a week, and a fix for a
known vulnerability at once.

## Code of conduct

Behaviour in this repository is covered by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
