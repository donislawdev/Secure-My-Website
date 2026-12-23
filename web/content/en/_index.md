---
title: Secure My Website
seoTitle: "Security headers checker for your website, with fixes"
description: "Check the security headers of your website: HSTS, CSP, CORS, cookies and 23 more. See what to fix first, save reports, run it in CI. Free and open source."
hero:
  eyebrow: Security headers checker
  lead: "**Secure My Website** checks the security headers of your website and tells you, in plain words, what to fix first. It sends a few ordinary requests, reads the headers and the HTML that tell browsers how to protect your visitors, and names the header and the value to send for each problem."
checks:
  eyebrow: Twenty-seven checks
  title: Everything one response says about your visitors' safety
  text: "The checks read the response of the page you enter, the redirects on the way to it and the HTML of the page, then what http:// of your site answers, its security.txt, who its DNS lets issue certificates and send mail for its domain, whether that DNS is signed and mail to the domain encrypted, whether the site works over IPv6, and, when you turn them on, whether the site is on the HSTS preload list and whether files that should never be public can be downloaded. Each result says what it means for your visitors and, for a problem, what to send instead."
  link:
    text: What each check looks at
    page: /checks
window:
  eyebrow: Desktop app
  title: Type an address, read the answer
  text: "The window opens every result with one sentence. When the page has problems, up to three of them come first, the most serious at the top, each with the header to send."
  steps:
    - "Type the address of a page, or paste a list of up to 20."
    - "Select **Inspect**. The answer and the problems to fix first open at the top."
    - "Open a check for what it means, what to do and the technical details."
    - "Save the result as an HTML, Markdown or JSON report, or compare it with an earlier one."
  alt: "The Secure My Website window on Windows: example.com typed and inspected, the answer with the three problems to fix first, the HSTS check opened to show what it means and what to do, the menu that saves the report as HTML, Markdown or JSON, and the same result in Polish."
  link:
    text: How the window works
    page: /docs/window
cli:
  eyebrow: Command line and CI
  title: The same engine in your pipeline
  text:
    - "`secure-my-website` gives the same answer as the window, in the terminal or as a report file. One engine runs both, so they cannot disagree."
    - "In CI, compare each run with a report you saved earlier. The job fails only when a warning is new, so known problems do not break every build."
  commands:
    - "# One page, the answer in the terminal"
    - "secure-my-website https://example.com/"
    - "# A report to attach to a ticket"
    - "secure-my-website https://example.com/ --html --output report.html"
    - "# Fail the job only on new warnings"
    - "secure-my-website --project shop.json --baseline baseline.json"
  link:
    text: Run it in CI
    page: /docs/ci
why:
  eyebrow: Why it exists
  title: Headers are one line each, and easy to get wrong
  items:
    - title: The browser says nothing
      text: "A Content-Security-Policy that lets an injected script run, HSTS on the home page but not on the page a redirect lands on, a cookie without `Secure` set by a login page nobody checks. The site works either way, so nobody notices."
    - title: A grade does not say what to send
      text: "Header scanners on the web answer with a letter for one public page. Secure My Website names the header and a value to start from, and explains why it matters to somebody who sees it for the first time."
    - title: It reaches what your machine reaches
      text: "A staging server, a site on localhost or one inside your company network, as easily as a public site. The addresses you check go nowhere else, unless you turn on the question about the HSTS preload list."
    - title: Built for QA and small teams
      text: "Up to 20 pages in one scan, reports to attach to a ticket or a pull request, projects to repeat a scan, and a CI gate that stays green until something actually gets worse."
promises:
  eyebrow: Careful by design
  title: Safe to point at your own sites
  items:
    - title: Ordinary requests only
      text: "It asks for the page, its address with http:// and its security.txt, asks for the page again as other sites would, and downloads the mail encryption policy of its domain. No attack payloads and no password guessing. It looks for files that should not be public only when you turn that on."
    - title: Certificates always verified
      text: "There is no switch to turn certificate checks off. A token goes only to the HTTPS addresses you enter and never follows a redirect."
    - title: No account, no telemetry
      text: "It connects only to the sites you check and to the address of the mail encryption policy of their domain, asks the DNS servers of your computer about them, and asks hstspreload.org only when you turn that on. No update check, no scan history and no account."
    - title: Reports that run nothing
      text: "The HTML report runs no script and loads nothing when opened. Its own Content-Security-Policy blocks every request."
    - title: Your files stay yours
      text: "It writes only where you tell it to, and never replaces a file that already exists."
    - title: Open source
      text: "GPL-3.0, on GitHub. Read what it does, build it yourself, and use it at work for free."
  link:
    text: What it sends and what it keeps
    page: /security
cta:
  title: Check your site
  text: "Windows, macOS and Linux. The window and the command line come together, free."
---
