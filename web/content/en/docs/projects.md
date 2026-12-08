---
title: Projects and accepted warnings
linkTitle: Projects
seoTitle: "Scan projects and accepted warnings"
description: "Keep the addresses and options of a security headers scan in a project file, and accept a known warning with a reason and a last day."
lead: "A project file keeps the addresses of a scan and its options, so the same scan runs again in the window or in CI. It never holds a token or a result."
---

## Save and open a project

In the window, **{{< program "project.save" >}}** and **{{< program "project.open" >}}** are in the top bar, and opening a project fills the form without sending anything. In the command line:

```
secure-my-website https://example.com/ https://example.com/login --save-project shop.json
secure-my-website --project shop.json --dry-run
secure-my-website --project shop.json --baseline baseline.json
```

`--save-project` sends nothing and never replaces a file. `--dry-run` checks the project and shows what a scan would do.

## The file

A project is a small JSON file:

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

A hand-written project can leave out `authentication`, `probeHttp3` and `acceptedWarnings`. Each address is kept as it will be requested, with the part after `?`, so do not save addresses that carry secrets. A project can be up to 1 MiB. A setting the program does not know, a setting given twice or a wrong value stops the command line with `2` before any request, and the message names it.

When the project uses a token, add `--bearer-stdin` to run it, and in the window enter the token again. The token itself is never saved.

## Accept a warning

Some warnings are deliberate, such as a staging site without HSTS. A project can accept one with a reason and, if you like, a last day. The warning stays in every report. A run of the project does not end with `1` because of it, and the answer at the top of a result leaves it out of the problems to fix first and says how many warnings of the page are accepted. After the last day, counted in UTC, it counts again.

In the window, open a warning in the result and choose **{{< program "accepted.accept" >}}**. Enter the reason, choose this address or every address of the project, and pick a last day if you want one. **{{< program "project.save" >}}** keeps it.

In the file, an accepted warning names the check and the explanation of the warning, as `id` and `detailKey` in a JSON report:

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

When the same check later warns for another reason, that is another warning. `address` and `lastDay` are optional, the reason is one line of up to 500 characters, and a project can accept up to 100 warnings. The command line ends with a summary: how many warnings are accepted, which acceptances are past their last day, and which matched nothing, for example because the problem was fixed.

The format of the project file is not frozen yet. A later release may still change it, and its notes will say how.
