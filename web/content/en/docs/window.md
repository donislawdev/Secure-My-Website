---
title: The window
seoTitle: "The desktop app: check security headers in a window"
description: "Check security headers in the Secure My Website window: add addresses, find the pages of a site, read the answer, save reports and compare results."
lead: "The window does everything the command line does, with the answer laid out to read at a glance. It speaks English and Polish."
---

{{< window alt="The Secure My Website window on Windows: example.com typed and inspected, the answer with the three problems to fix first, the HSTS check opened to show what it means and what to do, the menu that saves the report as HTML, Markdown or JSON, and the same result in Polish." >}}

## Check a page

Type an address and select **{{< program "inspect.start" >}}**. The result opens with the answer: one sentence and, when the page has problems, up to three of them under **{{< program "summary.startWith" >}}**. Select one to go to its check.

The checks follow in groups: **{{< program "status.warning" >}}**, **{{< program "status.review" >}}** and **{{< program "status.pass" >}}**. Results that need nothing wait folded under **{{< program "checks.folded" >}}**. Select a check to open **{{< program "finding.meaning" >}}**, **{{< program "finding.nextStep" >}}** and **{{< program "finding.technical" >}}**, or select **{{< program "checks.expandAll" >}}**.

## Check several pages

**{{< program "scan.add" >}}** under the address field adds another page to the scan, up to {{< fact "maxScanAddresses" >}}. Pasting a list with one address per line fills the fields at once. While the scan runs, the window shows which address it is checking, and **{{< program "scan.stop" >}}** records the rest as not checked.

**{{< program "pages.find" >}}** looks for pages in the links of a page and the sitemaps of its site, or in a file, and suggests which to check. [Several pages](/docs/several-pages) explains how the sample is chosen.

## Save and compare

**{{< program "export.title" >}}** in the header of the result saves it as HTML, Markdown or JSON, without another request. **{{< program "compare.savedAction" >}}** puts it next to an earlier report and marks every new warning. **{{< program "import.title" >}}** in the top bar shows a saved JSON report without sending anything. [Reports](/docs/reports) has the details.

## Keep a scan for next time

**{{< program "project.save" >}}** and **{{< program "project.open" >}}** in the top bar keep the addresses and options of a scan in a project file. Opening a project fills the form and sends nothing. A warning you decided to keep can be accepted in the project: open it in the result and choose **{{< program "accepted.accept" >}}**. [Projects](/docs/projects) explains both.

## Language

The language menu in the top bar switches the window between English and Polish, and the window opens in the language you chose last time. Reports saved from the window use its language.
