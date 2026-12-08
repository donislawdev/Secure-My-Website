---
title: Permissions-Policy
linkTitle: Permissions-Policy
seoTitle: "Permissions-Policy header check: camera, microphone and more"
description: "Check the Permissions-Policy header: which browser features such as the camera, microphone and geolocation a page and its embedded sites may use."
check: permissions
headers: ["Permissions-Policy"]
lead: "Permissions-Policy turns off browser features a page does not need, such as the camera, the microphone or the location, for the page and for every site it embeds."
sources:
  - "[W3C: Permissions Policy](https://www.w3.org/TR/permissions-policy/)"
  - "[MDN: Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## What it protects

Browsers ask the visitor before a page uses the camera or the microphone, so the header is extra protection, not the only one. It helps when an embedded widget, an advert or an injected script tries to use a feature the page itself never needs. Features turned off in the header are never offered, so the visitor is never asked.

## What the program says

| Result | When |
|---|---|
| {{< status "pass" >}} | The header limits which sites may use the features the program checks. |
| {{< status "review" >}} | It lets any embedded site (`*`) use at least one feature. |
| {{< status "review" >}} | Some features are written in a way the program cannot read, appear in more than one header, or the header has a syntax error or is too long. |
| {{< status "info" >}} | There is no Permissions-Policy. Browsers use their defaults. Adding one is optional. |
| {{< status "info" >}} | The header names none of the features the program checks, or there is only `Permissions-Policy-Report-Only`, which limits nothing. |
| {{< status "notApplicable" >}} | The response is not a page, such as JSON or an image. |

This check never says {{< program "status.warning" >}}: a page without the header is not unsafe. The technical details show a table of the powerful features the program looks at, such as the camera, the microphone and geolocation, with who may use each one.

## What to send

Turn off what the page does not use:

```
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

`()` allows nobody, `self` allows your own site, and a list such as `(self "https://maps.example.com")` allows the sites you name. Name only the embedded sites that really need a feature.

The syntax is not the one of the older `Feature-Policy` header. If your site still sends `Feature-Policy`, move its rules here, then remove it: the [outdated headers check](/checks/outdated-headers) points it out.
