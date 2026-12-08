# The project website

The source of `securemywebsite.donislawdev.com`, built with [Hugo](https://gohugo.io/). It is the
product page and the documentation, in English and Polish, and in more languages as each one is
finished.

## What it may say

Only what the program has. What the program says about itself, the site reads from the program or
from a file a test holds to it, and never writes by hand:

| What | From | Kept true by |
|---|---|---|
| the name of every check, what it looks at, every explanation and every piece of advice, the names of the statuses, the words of the window and the full `--help` | `../resources/en.json` and `../resources/pl.json`, mounted | the program reads the same files |
| the sign and the colour of each status, and the palette | `../resources/status-marks.json`, `../resources/status.css` and `../resources/palette.css`, mounted | the same |
| the checks in the order the program runs them, how many addresses one scan takes, the report formats, and the example result on the home page in each language | `data/facts/program.json` | the test in `../apps/desktop/src/site/facts.test.ts`, part of `npm run test:ui` |
| the icon and the link preview | `../resources/brand-mark.svg` and `../.github/social-preview/social-preview.png`, mounted | the program uses the same icon, and `../apps/desktop/src/social/content.test.ts` holds the preview to the program |
| the recording of the window | `../.github/media/secure-my-website.webp`, mounted, the same file the README shows | nothing: record it again from the real window when the window changes |

When the program changes what it says, the facts test fails until the file is written again:

```
UPDATE_SITE_FACTS=1 node --test apps/desktop/src/site/facts.test.ts
```

Run it from the root of the repository, then read the diff of `data/facts/program.json` and the
pages that show it before committing.

A page puts a text of the program into its sentences with shortcodes, so the words match the window
in every language:

- `{{< program "export.title" >}}` is a text of the program, by its key.
- `{{< status "warning" >}}` is a status with its sign and colour, as in a table of results.
- `{{< fact "maxScanAddresses" >}}` is a number from `data/facts/program.json`.
- `{{< cli-help >}}` is the full `--help` of the command line, in English as the program prints it.

A key or a fact the program does not have stops the build.

### The checks

Each page of `content/<language>/checks/` names its check in its front matter, as `check: hsts`, and
the build stops on a check the program does not have. Below the page's own words the template lists
every explanation and every piece of advice the program can give for that check, read from the
program's texts.

`data/checks.toml` says which check each text belongs to, by the prefix of its key, and which texts
belong to none, such as a redirect that stopped. The first page of Checks lists those shared texts.
A text of the program that belongs to no check and is not shared, or that two checks claim, stops the
build, so a new text of the program shows up here on the day it is added.

## Building it

```
cd web
hugo --printI18nWarnings --panicOnWarning
python ../.github/scripts/site_check.py public --config hugo.toml
```

The version of Hugo is the one `.github/workflows/site.yml` pins with its digest. The build refuses,
rather than writing a page with a hole in it, when a page links to a path with no page, a language
file lacks a word, or a page names a text, a fact or a check the program does not have.
`site_check.py` then reads every page it wrote: one `h1`, title and description lengths, canonical
addresses, `hreflang` that names back, the sitemap, every internal link and fragment, pictures with
a size and a text, and nothing loaded from another host. Its own tests:

```
cd .github/scripts
python -m unittest test_site_check
```

## Languages

English is served at the root and every other language under its own prefix, at the same paths:
`/pl/docs/ci/` is the Polish page of `/docs/ci/`. A language goes live only when every page is
translated: an English page under another language's address is a duplicate to a search engine.

A language lives in two places, and adding one changes no template:

- `content/<language>/`, with the same file names as `content/en/`, which is how Hugo pairs a page
  with its translations.
- `i18n/<language>.toml`, the words of the site's own interface.

It takes an entry under `[languages]` in `hugo.toml`, with `disableKinds` naming `404` as well as the
site's own three kinds, because GitHub Pages serves one 404 page, at the root. A language the program
does not speak also needs its texts: the pages of checks read them from `../resources/`.

The command line speaks English in every language, so commands, what they print and `--help` stay
English on every page. Comments in a block of configuration stay English too, because they are part
of a file a reader copies.

### Keeping translations current

Each translated page names, as `translatedFrom` in its front matter, the git blob id of the English
file it was translated from, and each language's file of words names its English file the same way,
on a `# translatedFrom:` line. After a change to an English page, from the root of the repository:

```
python .github/scripts/translations.py --config web/hugo.toml
```

It names every translation made from an older English file, with the `git diff` that shows what
changed. Translate that, then write the id it prints. It reports and never stops the build, and the
site workflow shows each finding as a warning on its run.

## Publishing

`.github/workflows/site.yml` builds and checks the site on every pull request and publishes nothing
there. It publishes after CI has passed on `main`, for the commit CI passed on. Starting the workflow
by hand from `main` publishes `main` again. GitHub Pages serves the site from the address in its
settings, and `static/CNAME` holds the same address.
