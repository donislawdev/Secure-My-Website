---
title: CSP and what the page loads
linkTitle: CSP and page load
seoTitle: "Will my CSP break my site? Check it against the page's scripts"
description: "Check whether your Content-Security-Policy blocks scripts or stylesheets the page itself loads, and whether a Report-Only policy would block them once enforced."
check: cspload
headers: ["Content-Security-Policy", "Content-Security-Policy-Report-Only"]
lead: "A Content-Security-Policy that is too strict for the page breaks it quietly: the browser drops a script and logs it in a console nobody opens. This check asks the question before your visitors do."
sources:
  - "[W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)"
  - "[MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy)"
  - "[MDN: Content-Security-Policy-Report-Only](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy-Report-Only)"
---

## What the program looks at

Every script and stylesheet in the HTML of the page, with its address or its code written in the page, and its `nonce`. Each one is compared with each policy the way a browser does it before loading: `script-src-elem`, `script-src` or `default-src` for scripts, the same for styles, with hosts, schemes, `'self'`, `nonce`, `'strict-dynamic'`, `'unsafe-inline'` and `upgrade-insecure-requests`. A policy in a `<meta>` tag covers only what comes after it in the page.

Not checked: event attributes such as `onclick`, `style` attributes, and scripts that other scripts add. The hashes of code written in the page are not computed, so an answer that depends on one is called uncertain, never blocked.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | An enforced policy blocks a script or stylesheet the page loads. |
| {{< status "review" >}} | Nothing is blocked today, but `Content-Security-Policy-Report-Only` would block something once you enforce it. |
| {{< status "info" >}} | The answer depends on a hash, the policy could not be read reliably, or only part of the page could be read. |
| {{< status "pass" >}} | The policy allows every script and stylesheet in the HTML of the page. |
| {{< status "notApplicable" >}} | The page has no CSP, or its HTML could not be read. |

The technical details list the first blocked addresses and every origin the page loads scripts and stylesheets from, which is where a new policy starts.

## How to use it

Write the policy as `Content-Security-Policy-Report-Only` first and run the check. When it says nothing would be blocked, open the page in a browser with the developer tools open to catch what scripts add later, then send the same value as `Content-Security-Policy`.
