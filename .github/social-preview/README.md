# Social preview

The picture GitHub shows when a link to this repository is shared. It is 1280 by 640 pixels, the size GitHub shows best, and well under the 1 MB it allows.

The picture is drawn by the desktop app itself, with its own colours, icon, status marks and texts, and with an example result that the app's own engine produced. When the program changes something the picture shows, a test fails until the picture is drawn again.

## What is here

| File | What it is |
|---|---|
| `social-preview.png` | The picture. **A build output**, committed because GitHub does not read it from the repository. Someone has to upload it. |
| `says.txt` | Every text on the picture, in the order it is drawn, then fingerprints of the colours, sizes and files that decide how it looks. Written by a test, never by hand. |
| `example-headers.txt` | The response headers of the example site on the picture. `shop.example` is a reserved name, so the site does not exist. |
| `example-report.json` | What the engine says about those headers: the result the picture shows. Written by a test, never by hand. |

## Uploading it

GitHub keeps the image in the repository settings, so a changed `.png` here changes nothing on its own. Open the repository, then **Settings**, find **Social preview**, select **Edit**, then **Upload an image...**, and pick `social-preview.png`. GitHub accepts an upload only for a public repository, or for a private one that already has an image, and shows the image only for a public repository.

## When the picture is out of date

Two tests watch it, and both run in CI:

- `the_social_preview_shows_what_the_engine_says` in `crates/header-audit/src/social_preview.rs` fails when the engine would answer `example-headers.txt` differently from `example-report.json`, for example after a new check or a changed verdict.
- `the social preview says what the program says today` in `apps/desktop/src/social/content.test.ts` fails when `says.txt` no longer matches the program: another number of checks, another address limit, another report format, another text, another example result, or another colour, size, icon or status mark.

To bring the picture up to date, from the root of the repository:

1. Rewrite the example result, if the engine test failed:

   ```sh
   UPDATE_SOCIAL_PREVIEW=1 cargo test --locked -p header-audit --lib social_preview
   ```

2. Rewrite `says.txt`:

   ```sh
   UPDATE_SOCIAL_PREVIEW=1 node --test apps/desktop/src/social/content.test.ts
   ```

3. Draw the picture. Start the window in a browser with `npm run dev`, open `http://127.0.0.1:1420/#social-preview` in Chrome or Edge, set the viewport to 1280 by 640 at a device pixel ratio of 1, and capture the node `<main class="social">` (in DevTools, **Capture node screenshot**). Start the browser with `--disable-lcd-text`, so the text has grey edges instead of the coloured edges of subpixel smoothing. The Inter typeface comes with the app, so nothing has to be installed.

4. Look at the picture. Nothing may be cut off or run past the edge. A text that is longer than before can need a smaller value in `resources/social-tokens.css`.

5. Commit `social-preview.png` with the files the tests rewrote, then upload the picture as described above.

## Where each word comes from

| On the picture | Comes from |
|---|---|
| Secure My Website, the peanut | `app.name` in `resources/en.json` and `resources/brand-mark.svg` |
| The headline, the lead and the words of the five points | the `social.*` keys in `resources/en.json` |
| The number of checks, and how many more there are after the four named ones | the list of checks, `checks` in `resources/checks.json` |
| Exposed files | the name of the check, `check.exposedfiles` in `resources/en.json` |
| Up to 20 pages | the address limit of a scan, `maxScanAddresses` in `apps/desktop/src/scan.ts` |
| HTML, Markdown and JSON | the formats a report can be saved in, `reportFormats` in `apps/desktop/src/exportFormats.ts` |
| Windows, macOS, Linux | `social.platforms` in `resources/en.json`. It has to name exactly the systems of the current release. |
| The counters, the bar and the four checks | `example-report.json`, counted and sorted the way the window does it: problems first, the most serious first (the weights in `resources/checks.json`), then in the order of the checks. Each line under a check is the line the window shows under it. |
| The colours, sizes and status marks | `resources/palette.css`, `resources/social-tokens.css`, `resources/tokens.css` and `resources/status-marks.json` |
