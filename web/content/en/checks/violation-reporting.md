---
title: Violation reporting
linkTitle: Violation reporting
seoTitle: "CSP reporting check: report-to, Reporting-Endpoints and Report-To"
description: "Check whether the reports your CSP, COOP, COEP, Integrity-Policy and NEL ask browsers to send have an https address to go to, or are silently dropped."
check: reporting
headers: ["Reporting-Endpoints", "Report-To", "NEL"]
lead: "A policy that reports what it blocks tells you when your site breaks or someone injects code. A report with nowhere to go tells you nothing, and nothing warns you about it."
sources:
  - "[W3C: Reporting API](https://www.w3.org/TR/reporting-1/)"
  - "[MDN: Reporting-Endpoints](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Reporting-Endpoints)"
  - "[MDN: CSP report-to](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/report-to)"
---

## How reporting works

A header names where its reports go: `report-to csp` in a CSP, `report-to="coop"` in COOP or COEP, `endpoints=(integrity)` in Integrity-Policy. `Reporting-Endpoints` gives each name an address. Browsers drop a report whose name has no address, ignore an address that is not https, and ignore the whole `Reporting-Endpoints` header if it is not written as `name="https://…"` pairs. The older `Report-To` header still works in some browsers and for Network Error Logging (NEL).

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | A header sends reports to a name with no address, or to an address that is not https. |
| {{< status "review" >}} | `Reporting-Endpoints` cannot be read, `report-uri` sends to `http://`, or a name is defined only in the old `Report-To` header. |
| {{< status "info" >}} | The CSP reports only with `report-uri`. It still works, but `report-to` is replacing it. |
| {{< status "pass" >}} | Every report has an https address to go to. |
| {{< status "notApplicable" >}} | The page does not ask for reports. That is optional. |

The program does not contact the report addresses, so it cannot tell whether they accept reports.

## What to send

```
Reporting-Endpoints: csp="https://example.com/reports/csp"
Content-Security-Policy: default-src 'self'; report-to csp; report-uri https://example.com/reports/csp
```

Keep `report-uri` next to `report-to` for browsers that know only the older directive. Keep `Report-To` only if you use NEL.
