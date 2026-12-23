---
title: Questions and answers
linkTitle: FAQ
layout: faq
seoTitle: "Security headers checker FAQ"
description: "Answers about Secure My Website and security headers: how it differs from online scanners, why there is no grade, localhost, CI, privacy and price."
lead: "Short answers to the questions people ask first."
faq:
  - question: What are security headers?
    answer: "HTTP response headers that tell the browser how to protect the visitors of a page: use only HTTPS (`Strict-Transport-Security`), run only allowed scripts (`Content-Security-Policy`), do not guess file types (`X-Content-Type-Options`), do not let other sites frame the page (`X-Frame-Options`), and more. Most of them are one line in the configuration of a server. [The checks](/checks) explain each one."
  - question: How is this different from a security headers scanner on the web?
    answer: "It runs on your machine, so it reaches staging, `localhost` and your company network, and the addresses stay with you. It checks up to 20 pages of a site in one go, explains each result and names the header to send. And it runs in CI, where it fails only on new warnings."
  - question: Why is there no score or grade?
    answer: "A grade hides what matters. A page without a Content-Security-Policy and a page without a Referrer-Policy are not one point apart. Each result says what it means instead, and the most serious problems come first."
  - question: My site works fine in the browser. Why does it get To fix?
    answer: "A site works the same with or without these headers. They matter on the day something goes wrong: an injected script, a visitor on a hostile Wi-Fi, a page shown inside somebody else's frame."
  - question: Can it check a site on localhost or in my company network?
    answer: "Yes, type its address. A site on plain HTTP works too, and HTTPS transport is then To fix. A token still needs HTTPS with a certificate the system trusts. The program does not use a proxy, so on a network that reaches the web only through one, it can check internal sites but not outside ones."
  - question: Does it change anything on my site?
    answer: "No. It sends `GET` requests, one `HEAD` request when you turn on the HTTP/3 check, and reads one page, `robots.txt` and the sitemaps when you ask it to find pages. [What it sends and what it keeps](/security) lists everything."
  - question: Does it need the internet?
    answer: "Only to reach the sites you check and to ask your DNS servers about them, and hstspreload.org when you turn on the HSTS preload list. The explanations are built in, in English and Polish. There is no telemetry, no update check and no account."
  - question: Does it check pages behind a login?
    answer: "Not through a browser: it does not run JavaScript or sign in. For an API, a [Bearer token](/docs/bearer-token) gets the signed-in response. Cookies a login page sets are checked when you check the login page."
  - question: Can I use it in CI?
    answer: "Yes. The command line ends with `1` when a check has a warning, and with a [baseline](/docs/ci) only when a warning is new, so known problems do not break every build. `3` means some addresses could not be checked."
  - question: Is it a vulnerability scanner?
    answer: "No. In order means the checked headers are set the way the guidance recommends. It says nothing about the code, the server or the data behind them. [Honest limits](/docs/limits) lists what it does not see."
  - question: Is it free? Can I use it at work?
    answer: "Yes to both. It is GPL-3.0 and costs nothing. The reports you make belong to you."
  - question: Which systems does it run on?
    answer: "Windows 10 and 11, macOS and Linux. The window and the command line come together, and the command line needs nothing else on any system. [Get it](/download) lists what the window needs."
---
