# Media

The animation the front page of the repository plays.

## What is here

| File | What it is |
|---|---|
| `secure-my-website.webp` | A looping animation of the desktop app on Windows Server 2025, 23 seconds long, 1200 by 850 pixels at 20 frames per second, about 400 KB. It types `example.com`, inspects it, opens the HSTS check from the problems to fix first, opens the menu that saves the report, and switches the window to Polish. |

The page is the real window, recorded in December 2026 with the frames Chromium paints, so it has
no title bar. The arrow pointer is drawn into the page during the recording, because the recording
moves no real mouse.

## Why it is an animation and not a film

GitHub shows a looping picture on the front page of a repository everywhere, while a film kept in
the repository is offered as a download. A film with controls has to be uploaded through the editor
of the README on GitHub, which stores it outside the repository.

The frames were joined with FFmpeg, from a list that gives each frame the time it was on screen:

```
ffmpeg -f concat -safe 0 -i frames.txt -vf "fps=20,scale=1200:-1:flags=lanczos" -c:v libwebp_anim -lossless 0 -q:v 80 -compression_level 6 -loop 0 secure-my-website.webp
```

## Changing it

Replace the file and keep its name, so the README does not change. Every version stays in the
history of the repository for good, so a new animation should be no larger than the one it replaces.

Look at an animation before committing it. What is on screen goes public with it: addresses, window
titles and file names.
